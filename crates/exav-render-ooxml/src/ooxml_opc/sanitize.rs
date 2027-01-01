// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};

use crate::shim::quick_xml::events::{BytesCData, BytesStart, BytesText, Event};
use crate::shim::quick_xml::name::{Namespace, ResolveResult};
use crate::shim::quick_xml::{NsReader, Reader, Writer, XmlVersion};

use crate::ooxml_opc::{rezip_parts_preserving, unzip_parts};

const CONTENT_TYPES_NAMESPACE: &[u8] =
    b"http://schemas.openxmlformats.org/package/2006/content-types";
const RELATIONSHIPS_NAMESPACE: &[u8] =
    b"http://schemas.openxmlformats.org/package/2006/relationships";
const MARKUP_COMPATIBILITY_NAMESPACE: &[u8] =
    b"http://schemas.openxmlformats.org/markup-compatibility/2006";
const OFFICE_DOCUMENT_RELATIONSHIP: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
const STRICT_OFFICE_DOCUMENT_RELATIONSHIP: &str =
    "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument";
const VISIO_DOCUMENT_RELATIONSHIP: &str =
    "http://schemas.microsoft.com/visio/2010/relationships/document";
const MAX_XML_DEPTH: usize = 256;
const MAX_PACKAGE_XML_EVENTS: usize = 4_000_000;
const MAX_PACKAGE_XML_ATTRIBUTE_BYTES: usize = 64 * 1024 * 1024;
const MAX_XML_ATTRIBUTES_PER_ELEMENT: usize = 1_024;
const MAX_XML_ATTRIBUTE_BYTES_PER_ELEMENT: usize = 4 * 1024 * 1024;

pub fn sanitize_package(data: &[u8]) -> Result<Vec<u8>, String> {
    sanitize_package_inner(data, None)
}

pub fn sanitize_package_for_format(data: &[u8], expected_format: &str) -> Result<Vec<u8>, String> {
    if !matches!(
        expected_format,
        "docx" | "dotx" | "xlsx" | "xltx" | "pptx" | "potx" | "ppsx" | "vsdx" | "vstx"
    ) {
        return Err(format!("unsupported OOXML format: {expected_format}"));
    }
    sanitize_package_inner(data, Some(expected_format))
}

fn sanitize_package_inner(data: &[u8], expected_format: Option<&str>) -> Result<Vec<u8>, String> {
    let mut parts = unzip_parts(data)?;
    let mut xml_budget = XmlBudget::default();
    let (detected, content_types) = if expected_format.is_some() {
        let (kind, content_types) = detect_package_kind_with_budget(&parts, &mut xml_budget)
            .map_err(|error| error.to_string())?;
        (kind, Some(content_types))
    } else {
        detect_format_with_budget(&parts, &mut xml_budget)?
    };
    if let Some(expected) = expected_format
        && detected.sanitized_format() != expected
    {
        return Err(format!(
            "claimed {expected} content does not match detected {} package",
            detected.format()
        ));
    }

    let mut removed: HashSet<String> = parts
        .iter()
        .filter(|(path, _)| {
            !path.eq_ignore_ascii_case("[Content_Types].xml")
                && dangerous_part(path, content_types.as_ref())
        })
        .map(|(path, _)| normalize_part_name(path).into_owned())
        .collect();
    if let Some(content_types) = &content_types {
        removed.extend(
            content_types
                .dangerous
                .iter()
                .filter(|path| path.as_str() != "[content_types].xml")
                .cloned(),
        );
    }

    if matches!(
        detected,
        DocumentKind::Xlsx
            | DocumentKind::Xlsm
            | DocumentKind::Xltx
            | DocumentKind::Xltm
            | DocumentKind::Xlam
    ) {
        sanitize_workbook_sheets(
            &mut parts,
            &mut removed,
            content_types.as_ref(),
            &mut xml_budget,
        )?;
    }
    if !removed.is_empty() {
        parts.retain(|(path, _)| !removed.contains(normalize_part_name(path).as_ref()));
    }
    for (path, bytes) in &mut parts {
        let lower = path.to_ascii_lowercase();
        let content_type = content_types
            .as_ref()
            .and_then(|content_types| content_types.content_type_for(path));
        if lower == "[content_types].xml" {
            *bytes = sanitize_content_types(bytes, &removed, path, &mut xml_budget)?;
        } else if lower.ends_with(".rels")
            || content_type.is_some_and(is_relationships_content_type)
        {
            *bytes = sanitize_relationships(
                bytes,
                &removed,
                content_types.as_ref(),
                path,
                &mut xml_budget,
            )?;
        } else if is_xml_part(&lower) || content_type.is_some_and(is_xml_content_type) {
            *bytes = neutralize_fields(bytes, path, &mut xml_budget)?;
        }
    }
    rezip_parts_preserving(&parts, data)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum DocumentKind {
    Docx,
    Docm,
    Xlsx,
    Xlsm,
    Pptx,
    Pptm,
    Vsdx,
    Vsdm,
    Vssx,
    Vssm,
    Vstx,
    Vstm,
    Dotx,
    Dotm,
    Xltx,
    Xltm,
    Xlam,
    Potx,
    Potm,
    Ppsx,
    Ppsm,
    Ppam,
}

impl DocumentKind {
    pub fn format(self) -> &'static str {
        match self {
            Self::Docx => "docx",
            Self::Docm => "docm",
            Self::Dotx => "dotx",
            Self::Dotm => "dotm",
            Self::Xlsx => "xlsx",
            Self::Xlsm => "xlsm",
            Self::Xltx => "xltx",
            Self::Xltm => "xltm",
            Self::Xlam => "xlam",
            Self::Pptx => "pptx",
            Self::Pptm => "pptm",
            Self::Potx => "potx",
            Self::Potm => "potm",
            Self::Ppsx => "ppsx",
            Self::Ppsm => "ppsm",
            Self::Ppam => "ppam",
            Self::Vsdx => "vsdx",
            Self::Vsdm => "vsdm",
            Self::Vssx => "vssx",
            Self::Vssm => "vssm",
            Self::Vstx => "vstx",
            Self::Vstm => "vstm",
        }
    }

    fn sanitized_format(self) -> &'static str {
        match self {
            Self::Docm => "docx",
            Self::Dotm => "dotx",
            Self::Xlsm | Self::Xlam => "xlsx",
            Self::Xltm => "xltx",
            Self::Pptm | Self::Ppam => "pptx",
            Self::Potm => "potx",
            Self::Ppsm => "ppsx",
            _ => self.format(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DocumentKindError {
    MissingContentTypes,
    InvalidContentTypes(String),
    MissingPackageRelationships,
    InvalidPackageRelationships(String),
    MissingMainDocumentRelationship,
    ConflictingMainDocumentRelationships(Vec<String>),
    MissingMainDocumentPart(String),
    MissingMainDocumentKind,
}

impl std::fmt::Display for DocumentKindError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingContentTypes => formatter.write_str("missing [Content_Types].xml"),
            Self::InvalidContentTypes(error) => {
                write!(formatter, "invalid [Content_Types].xml: {error}")
            }
            Self::MissingPackageRelationships => formatter.write_str("missing _rels/.rels"),
            Self::InvalidPackageRelationships(error) => {
                write!(formatter, "invalid _rels/.rels: {error}")
            }
            Self::MissingMainDocumentRelationship => {
                formatter.write_str("missing main document relationship")
            }
            Self::ConflictingMainDocumentRelationships(parts) => {
                write!(
                    formatter,
                    "conflicting main document relationships: {parts:?}"
                )
            }
            Self::MissingMainDocumentPart(part) => {
                write!(formatter, "missing main document part: {part}")
            }
            Self::MissingMainDocumentKind => {
                formatter.write_str("missing recognized main document content type")
            }
        }
    }
}

impl std::error::Error for DocumentKindError {}

pub fn detect_package_kind(parts: &[(String, Vec<u8>)]) -> Result<DocumentKind, DocumentKindError> {
    let mut xml_budget = XmlBudget::default();
    detect_package_kind_with_budget(parts, &mut xml_budget).map(|(kind, _)| kind)
}

fn detect_package_kind_with_budget(
    parts: &[(String, Vec<u8>)],
    xml_budget: &mut XmlBudget,
) -> Result<(DocumentKind, ContentTypes), DocumentKindError> {
    let part_names: HashSet<String> = parts
        .iter()
        .map(|(path, _)| normalize_part_name(path).into_owned())
        .collect();
    let main_document = main_document_part(parts, &part_names, xml_budget)?;
    let content_types = parse_content_types_with_budget(parts, xml_budget)?;
    let content_type = content_types
        .content_type_for(&main_document.part_name)
        .ok_or(DocumentKindError::MissingMainDocumentKind)?;
    let kind =
        declared_main_kind(content_type).ok_or(DocumentKindError::MissingMainDocumentKind)?;
    if main_document.relationship_kind.accepts(kind) {
        Ok((kind, content_types))
    } else {
        Err(invalid_relationships(
            "main relationship type does not match document content type",
        ))
    }
}

pub struct ContentTypes {
    overrides: BTreeMap<String, String>,
    defaults: BTreeMap<String, String>,
    /// Parts named by any `Override` (any depth, any namespace prefix) whose
    /// declared content type is macro/embedding-dangerous.
    dangerous: HashSet<String>,
}

impl ContentTypes {
    pub fn content_type_for(&self, part_name: &str) -> Option<&str> {
        let part_name = normalize_part_name(part_name);
        if let Some(content_type) = self.overrides.get(part_name.as_ref()) {
            return Some(content_type);
        }
        let (_, extension) = part_name.rsplit_once('.')?;
        self.defaults
            .get(&extension.to_ascii_lowercase())
            .map(String::as_str)
    }
}

pub fn parse_content_types(parts: &[(String, Vec<u8>)]) -> Result<ContentTypes, DocumentKindError> {
    parse_content_types_with_budget(parts, &mut XmlBudget::default())
}

fn parse_content_types_with_budget(
    parts: &[(String, Vec<u8>)],
    xml_budget: &mut XmlBudget,
) -> Result<ContentTypes, DocumentKindError> {
    let (_, bytes) = parts
        .iter()
        .find(|(path, _)| path.eq_ignore_ascii_case("[Content_Types].xml"))
        .ok_or(DocumentKindError::MissingContentTypes)?;
    validate_xml_limits(bytes, "[Content_Types].xml", xml_budget)
        .map_err(DocumentKindError::InvalidContentTypes)?;
    let mut reader = NsReader::from_reader(bytes.as_slice());
    let mut overrides = BTreeMap::new();
    let mut defaults = BTreeMap::new();
    let mut dangerous = HashSet::new();
    let mut declaration_count = 0_usize;
    let mut depth = 0_usize;
    let mut root_seen = false;
    loop {
        match read_decoded_namespace_event(&mut reader)
            .map_err(|error| DocumentKindError::InvalidContentTypes(error.to_string()))?
        {
            (namespace, Event::Start(start)) => {
                let local = start.name().local_name();
                if depth == 0 {
                    if root_seen {
                        return Err(invalid_content_types("multiple root elements"));
                    }
                    root_seen = true;
                    if local.as_ref() != b"Types" || !is_content_types_namespace(&namespace) {
                        return Err(invalid_content_types("unexpected root element"));
                    }
                } else if depth == 1
                    && is_content_types_namespace(&namespace)
                    && matches!(local.as_ref(), b"Override" | b"Default")
                {
                    record_content_type(
                        &reader,
                        &start,
                        &mut overrides,
                        &mut defaults,
                        &mut declaration_count,
                    )?;
                }
                if local.as_ref() == b"Override" {
                    record_dangerous_override(&reader, &start, &mut dangerous)?;
                }
                depth += 1;
            }
            (namespace, Event::Empty(start)) => {
                let local = start.name().local_name();
                if depth == 0 {
                    if root_seen {
                        return Err(invalid_content_types("multiple root elements"));
                    }
                    root_seen = true;
                    if local.as_ref() != b"Types" || !is_content_types_namespace(&namespace) {
                        return Err(invalid_content_types("unexpected root element"));
                    }
                } else if depth == 1
                    && is_content_types_namespace(&namespace)
                    && matches!(local.as_ref(), b"Override" | b"Default")
                {
                    record_content_type(
                        &reader,
                        &start,
                        &mut overrides,
                        &mut defaults,
                        &mut declaration_count,
                    )?;
                }
                if local.as_ref() == b"Override" {
                    record_dangerous_override(&reader, &start, &mut dangerous)?;
                }
            }
            (_, Event::End(_)) => {
                if depth == 0 {
                    return Err(invalid_content_types("unexpected closing element"));
                }
                depth -= 1;
            }
            (_, Event::DocType(_)) => {
                return Err(invalid_content_types("DTD is forbidden"));
            }
            (_, Event::Text(text)) if depth == 0 && !xml_whitespace(text.as_ref()) => {
                return Err(invalid_content_types("text outside root element"));
            }
            (_, Event::CData(_)) if depth == 0 => {
                return Err(invalid_content_types("CDATA outside root element"));
            }
            (_, Event::Eof) => {
                if !root_seen {
                    return Err(invalid_content_types("missing root element"));
                }
                if depth != 0 {
                    return Err(invalid_content_types("unexpected EOF"));
                }
                break;
            }
            _ => {}
        }
    }
    Ok(ContentTypes {
        overrides,
        defaults,
        dangerous,
    })
}

fn record_dangerous_override(
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
    dangerous: &mut HashSet<String>,
) -> Result<(), DocumentKindError> {
    let values = content_type_attributes(reader, start)?;
    if let (Some(part_name), Some(content_type)) = (
        attribute_value(&values, "PartName"),
        attribute_value(&values, "ContentType"),
    ) && dangerous_content_type(content_type)
    {
        dangerous.insert(normalize_part_name(part_name).into_owned());
    }
    Ok(())
}

// Namespace names are attribute values, so references in them spell the same URI. Each
// declaration holding one is decoded once, into a binding that shadows the raw one; a value
// that does not decode or bind keeps the raw binding.
fn read_decoded_namespace_event<'r, 'i>(
    reader: &'r mut NsReader<&'i [u8]>,
) -> crate::shim::quick_xml::Result<(ResolveResult<'r>, Event<'i>)> {
    let event = reader.read_event()?;
    if let Event::Start(start) | Event::Empty(start) = &event {
        let decoder = reader.decoder();
        for attribute in start.attributes().with_checks(false) {
            let Ok(attribute) = attribute else { break };
            if let Some(prefix) = attribute.key.as_namespace_binding()
                && attribute.value.contains(&b'&')
                && let Ok(value) =
                    attribute.decoded_and_normalized_value(XmlVersion::Implicit1_0, decoder)
            {
                let _ = reader
                    .resolver_mut()
                    .add(prefix, Namespace(value.as_bytes()));
            }
        }
    }
    Ok(reader.resolver().resolve_event(event))
}

fn is_content_types_namespace(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(namespace)
        if namespace.0 == CONTENT_TYPES_NAMESPACE)
}

fn invalid_content_types(error: &str) -> DocumentKindError {
    DocumentKindError::InvalidContentTypes(error.to_owned())
}

fn record_content_type(
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
    overrides: &mut BTreeMap<String, String>,
    defaults: &mut BTreeMap<String, String>,
    declaration_count: &mut usize,
) -> Result<(), DocumentKindError> {
    *declaration_count += 1;
    if *declaration_count > crate::ooxml_opc::MAX_ENTRY_COUNT * 2 {
        return Err(invalid_content_types("too many content type declarations"));
    }
    let values = content_type_attributes(reader, start)?;
    match start.name().local_name().as_ref() {
        b"Override" => {
            let part_name = attribute_value(&values, "PartName")
                .ok_or_else(|| invalid_content_types("Override missing PartName"))?;
            let content_type = attribute_value(&values, "ContentType")
                .ok_or_else(|| invalid_content_types("Override missing ContentType"))?;
            let part_name = normalize_part_name(part_name).into_owned();
            if overrides
                .insert(part_name.clone(), content_type.to_owned())
                .is_some()
            {
                return Err(invalid_content_types(&format!(
                    "duplicate Override for {part_name}"
                )));
            }
        }
        b"Default" => {
            let extension = attribute_value(&values, "Extension")
                .ok_or_else(|| invalid_content_types("Default missing Extension"))?
                .to_ascii_lowercase();
            let content_type = attribute_value(&values, "ContentType")
                .ok_or_else(|| invalid_content_types("Default missing ContentType"))?;
            if defaults
                .insert(extension.clone(), content_type.to_owned())
                .is_some()
            {
                return Err(invalid_content_types(&format!(
                    "duplicate Default for {extension}"
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

fn content_type_attributes(
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
) -> Result<Vec<(String, String)>, DocumentKindError> {
    start
        .attributes()
        .map(|attribute| {
            let attribute = attribute
                .map_err(|error| DocumentKindError::InvalidContentTypes(error.to_string()))?;
            let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
            let value = attribute
                .decoded_and_normalized_value(XmlVersion::Implicit1_0, reader.decoder())
                .map_err(|error| DocumentKindError::InvalidContentTypes(error.to_string()))?
                .into_owned();
            Ok((key, value))
        })
        .collect()
}

struct MainDocument {
    part_name: String,
    relationship_kind: MainRelationshipKind,
}

#[derive(Clone, Copy)]
enum MainRelationshipKind {
    OfficeDocument,
    VisioDocument,
}

impl MainRelationshipKind {
    fn accepts(self, kind: DocumentKind) -> bool {
        match self {
            Self::OfficeDocument => matches!(
                kind,
                DocumentKind::Docx
                    | DocumentKind::Docm
                    | DocumentKind::Dotx
                    | DocumentKind::Dotm
                    | DocumentKind::Xlsx
                    | DocumentKind::Xlsm
                    | DocumentKind::Xltx
                    | DocumentKind::Xltm
                    | DocumentKind::Xlam
                    | DocumentKind::Pptx
                    | DocumentKind::Pptm
                    | DocumentKind::Potx
                    | DocumentKind::Potm
                    | DocumentKind::Ppsx
                    | DocumentKind::Ppsm
                    | DocumentKind::Ppam
            ),
            Self::VisioDocument => matches!(
                kind,
                DocumentKind::Vsdx
                    | DocumentKind::Vsdm
                    | DocumentKind::Vssx
                    | DocumentKind::Vssm
                    | DocumentKind::Vstx
                    | DocumentKind::Vstm
            ),
        }
    }
}

fn main_document_part(
    parts: &[(String, Vec<u8>)],
    part_names: &HashSet<String>,
    xml_budget: &mut XmlBudget,
) -> Result<MainDocument, DocumentKindError> {
    let (_, bytes) = parts
        .iter()
        .find(|(path, _)| path.eq_ignore_ascii_case("_rels/.rels"))
        .ok_or(DocumentKindError::MissingPackageRelationships)?;
    validate_xml_limits(bytes, "_rels/.rels", xml_budget)
        .map_err(DocumentKindError::InvalidPackageRelationships)?;
    let mut reader = NsReader::from_reader(bytes.as_slice());
    let mut targets = Vec::new();
    let mut depth = 0_usize;
    let mut root_seen = false;
    loop {
        match read_decoded_namespace_event(&mut reader)
            .map_err(|error| DocumentKindError::InvalidPackageRelationships(error.to_string()))?
        {
            (namespace, Event::Start(start)) => {
                let local = start.name().local_name();
                if depth == 0 {
                    if root_seen {
                        return Err(invalid_relationships("multiple root elements"));
                    }
                    root_seen = true;
                    if local.as_ref() != b"Relationships" || !is_relationships_namespace(&namespace)
                    {
                        return Err(invalid_relationships("unexpected root element"));
                    }
                } else if depth == 1
                    && local.as_ref() == b"Relationship"
                    && is_relationships_namespace(&namespace)
                {
                    record_main_relationship(&reader, &start, &mut targets)?;
                }
                depth += 1;
            }
            (namespace, Event::Empty(start)) => {
                let local = start.name().local_name();
                if depth == 0 {
                    if root_seen {
                        return Err(invalid_relationships("multiple root elements"));
                    }
                    root_seen = true;
                    if local.as_ref() != b"Relationships" || !is_relationships_namespace(&namespace)
                    {
                        return Err(invalid_relationships("unexpected root element"));
                    }
                } else if depth == 1
                    && local.as_ref() == b"Relationship"
                    && is_relationships_namespace(&namespace)
                {
                    record_main_relationship(&reader, &start, &mut targets)?;
                }
            }
            (_, Event::End(_)) => {
                if depth == 0 {
                    return Err(invalid_relationships("unexpected closing element"));
                }
                depth -= 1;
            }
            (_, Event::DocType(_)) => return Err(invalid_relationships("DTD is forbidden")),
            (_, Event::Text(text)) if depth == 0 && !xml_whitespace(text.as_ref()) => {
                return Err(invalid_relationships("text outside root element"));
            }
            (_, Event::CData(_)) if depth == 0 => {
                return Err(invalid_relationships("CDATA outside root element"));
            }
            (_, Event::Eof) => {
                if !root_seen {
                    return Err(invalid_relationships("missing root element"));
                }
                if depth != 0 {
                    return Err(invalid_relationships("unexpected EOF"));
                }
                break;
            }
            _ => {}
        }
    }
    let (main_part, relationship_kind) = match targets.as_slice() {
        [] => return Err(DocumentKindError::MissingMainDocumentRelationship),
        [(target, relationship_kind)] => (target.clone(), *relationship_kind),
        _ => {
            return Err(DocumentKindError::ConflictingMainDocumentRelationships(
                targets.into_iter().map(|(target, _)| target).collect(),
            ));
        }
    };
    if !part_names.contains(&main_part) {
        return Err(DocumentKindError::MissingMainDocumentPart(main_part));
    }
    Ok(MainDocument {
        part_name: main_part,
        relationship_kind,
    })
}

fn is_relationships_namespace(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(namespace)
        if namespace.0 == RELATIONSHIPS_NAMESPACE)
}

fn invalid_relationships(error: &str) -> DocumentKindError {
    DocumentKindError::InvalidPackageRelationships(error.to_owned())
}

fn record_main_relationship(
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
    targets: &mut Vec<(String, MainRelationshipKind)>,
) -> Result<(), DocumentKindError> {
    let values = attributes(reader, start, "_rels/.rels")
        .map_err(DocumentKindError::InvalidPackageRelationships)?;
    let relationship_type = attribute_value(&values, "Type")
        .ok_or_else(|| invalid_relationships("Relationship missing Type"))?;
    let target = attribute_value(&values, "Target")
        .ok_or_else(|| invalid_relationships("Relationship missing Target"))?;
    let relationship_kind = match relationship_type {
        OFFICE_DOCUMENT_RELATIONSHIP | STRICT_OFFICE_DOCUMENT_RELATIONSHIP => {
            MainRelationshipKind::OfficeDocument
        }
        VISIO_DOCUMENT_RELATIONSHIP => MainRelationshipKind::VisioDocument,
        _ => return Ok(()),
    };
    let target_mode = attribute_value(&values, "TargetMode")
        .unwrap_or_default()
        .trim();
    if (!target_mode.is_empty() && !target_mode.eq_ignore_ascii_case("Internal"))
        || external_target(target)
    {
        return Err(invalid_relationships(
            "main document relationship must be internal",
        ));
    }
    // The main part decides the package kind, so a target above the root stays invalid.
    let target = resolve_target("_rels/.rels", target)
        .and_then(|(target, climbed)| (!climbed).then_some(target))
        .ok_or_else(|| invalid_relationships("invalid main document target"))?;
    if targets.len() < 2 {
        targets.push((target, relationship_kind));
    }
    Ok(())
}

fn xml_whitespace(bytes: &[u8]) -> bool {
    bytes.iter().all(u8::is_ascii_whitespace)
}

fn declared_main_kind(content_type: &str) -> Option<DocumentKind> {
    let content_type = content_type.to_ascii_lowercase();
    match content_type.as_str() {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml" => {
            Some(DocumentKind::Docx)
        }
        "application/vnd.ms-word.document.macroenabled.main+xml" => Some(DocumentKind::Docm),
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml" => {
            Some(DocumentKind::Dotx)
        }
        "application/vnd.ms-word.template.macroenabledtemplate.main+xml" => {
            Some(DocumentKind::Dotm)
        }
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml" => {
            Some(DocumentKind::Xlsx)
        }
        "application/vnd.ms-excel.sheet.macroenabled.main+xml" => Some(DocumentKind::Xlsm),
        "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml" => {
            Some(DocumentKind::Xltx)
        }
        "application/vnd.ms-excel.template.macroenabled.main+xml" => Some(DocumentKind::Xltm),
        "application/vnd.ms-excel.addin.macroenabled.main+xml" => Some(DocumentKind::Xlam),
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml" => {
            Some(DocumentKind::Pptx)
        }
        "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml" => {
            Some(DocumentKind::Pptm)
        }
        "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml" => {
            Some(DocumentKind::Potx)
        }
        "application/vnd.ms-powerpoint.template.macroenabled.main+xml" => Some(DocumentKind::Potm),
        "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml" => {
            Some(DocumentKind::Ppsx)
        }
        "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml" => Some(DocumentKind::Ppsm),
        "application/vnd.ms-powerpoint.addin.macroenabled.main+xml" => Some(DocumentKind::Ppam),
        "application/vnd.ms-visio.drawing.main+xml" => Some(DocumentKind::Vsdx),
        "application/vnd.ms-visio.drawing.macroenabled.main+xml" => Some(DocumentKind::Vsdm),
        "application/vnd.ms-visio.stencil.main+xml" => Some(DocumentKind::Vssx),
        "application/vnd.ms-visio.stencil.macroenabled.main+xml" => Some(DocumentKind::Vssm),
        "application/vnd.ms-visio.template.main+xml" => Some(DocumentKind::Vstx),
        "application/vnd.ms-visio.template.macroenabled.main+xml" => Some(DocumentKind::Vstm),
        _ => None,
    }
}

fn detect_format_with_budget(
    parts: &[(String, Vec<u8>)],
    xml_budget: &mut XmlBudget,
) -> Result<(DocumentKind, Option<ContentTypes>), String> {
    match detect_package_kind_with_budget(parts, xml_budget) {
        Ok((kind, content_types)) => return Ok((kind, Some(content_types))),
        Err(error @ DocumentKindError::InvalidContentTypes(_))
        | Err(error @ DocumentKindError::InvalidPackageRelationships(_))
        | Err(error @ DocumentKindError::ConflictingMainDocumentRelationships(_)) => {
            return Err(error.to_string());
        }
        Err(_) => {}
    }
    let kind = if has_part(parts, "word/document.xml") {
        DocumentKind::Docx
    } else if has_part(parts, "xl/workbook.xml") {
        DocumentKind::Xlsx
    } else if has_part(parts, "ppt/presentation.xml") {
        DocumentKind::Pptx
    } else {
        return Err("could not detect DOCX, XLSX, PPTX, or VSDX package".to_owned());
    };
    let content_types = match parse_content_types_with_budget(parts, xml_budget) {
        Ok(content_types) => Some(content_types),
        Err(DocumentKindError::MissingContentTypes) => None,
        Err(error) => return Err(error.to_string()),
    };
    Ok((kind, content_types))
}

fn has_part(parts: &[(String, Vec<u8>)], expected: &str) -> bool {
    parts
        .iter()
        .any(|(path, _)| path.eq_ignore_ascii_case(expected))
}

fn sanitize_content_types(
    xml: &[u8],
    removed: &HashSet<String>,
    path: &str,
    xml_budget: &mut XmlBudget,
) -> Result<Vec<u8>, String> {
    let needs_validation = xml_budget.needs_validation(path);
    let mut reader = Reader::from_reader(xml);
    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    let mut skip_depth = 0_usize;
    let mut depth = 0_usize;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        if needs_validation {
            validate_xml_event(&event, path, xml_budget, &mut depth)?;
        }
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth -= 1,
                Event::Eof => return Err(format!("unexpected EOF in {path}")),
                _ => {}
            }
            continue;
        }
        match event {
            Event::Start(start) => {
                let local = start.name().local_name();
                let name = local.as_ref();
                let values = attributes(&reader, &start, path)?;
                if remove_content_type_entry(name, &values, removed) {
                    skip_depth = 1;
                } else {
                    write_start(
                        &mut writer,
                        rewrite_content_type(start, values),
                        false,
                        path,
                    )?;
                }
            }
            Event::Empty(start) => {
                let local = start.name().local_name();
                let name = local.as_ref();
                let values = attributes(&reader, &start, path)?;
                if !remove_content_type_entry(name, &values, removed) {
                    write_start(&mut writer, rewrite_content_type(start, values), true, path)?;
                }
            }
            Event::DocType(_) => return Err(format!("DTD is forbidden in {path}")),
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => return Ok(writer.into_inner()),
            other => write(&mut writer, other, path)?,
        }
    }
}

fn remove_content_type_entry(
    element: &[u8],
    attributes: &[(String, String)],
    removed: &HashSet<String>,
) -> bool {
    let content_type = attribute_value(attributes, "ContentType");
    if content_type.is_some_and(dangerous_content_type) {
        return true;
    }
    element == b"Override"
        && attribute_value(attributes, "PartName")
            .is_some_and(|path| removed.contains(normalize_part_name(path).as_ref()))
}

fn rewrite_content_type(
    start: BytesStart<'_>,
    attributes: Vec<(String, String)>,
) -> BytesStart<'static> {
    let mut output = start.into_owned();
    output.clear_attributes();
    for (key, value) in attributes {
        let value = if key == "ContentType" {
            macro_free_content_type(&value).to_owned()
        } else {
            value
        };
        output.push_attribute((key.as_str(), value.as_str()));
    }
    output
}

fn macro_free_content_type(content_type: &str) -> &str {
    match content_type.to_ascii_lowercase().as_str() {
        "application/vnd.ms-word.document.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        }
        "application/vnd.ms-word.template.macroenabledtemplate.main+xml" => {
            "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml"
        }
        "application/vnd.ms-excel.sheet.macroenabled.main+xml"
        | "application/vnd.ms-excel.addin.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"
        }
        "application/vnd.ms-excel.template.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml"
        }
        "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml"
        | "application/vnd.ms-powerpoint.addin.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        }
        "application/vnd.ms-powerpoint.template.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.presentationml.template.main+xml"
        }
        "application/vnd.ms-powerpoint.slideshow.macroenabled.main+xml" => {
            "application/vnd.openxmlformats-officedocument.presentationml.slideshow.main+xml"
        }
        _ => content_type,
    }
}

fn sanitize_relationships(
    xml: &[u8],
    removed: &HashSet<String>,
    content_types: Option<&ContentTypes>,
    path: &str,
    xml_budget: &mut XmlBudget,
) -> Result<Vec<u8>, String> {
    let needs_validation = xml_budget.needs_validation(path);
    let mut reader = Reader::from_reader(xml);
    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    let mut skip_depth = 0_usize;
    let mut depth = 0_usize;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        if needs_validation {
            validate_xml_event(&event, path, xml_budget, &mut depth)?;
        }
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth -= 1,
                Event::Eof => return Err(format!("unexpected EOF in {path}")),
                _ => {}
            }
            continue;
        }
        match event {
            Event::Start(start) => {
                let remove = start.name().local_name().as_ref() == b"Relationship"
                    && remove_relationship(
                        &attributes(&reader, &start, path)?,
                        removed,
                        content_types,
                        path,
                    );
                if remove {
                    skip_depth = 1;
                } else {
                    write_start(&mut writer, start.into_owned(), false, path)?;
                }
            }
            Event::Empty(start) => {
                let remove = start.name().local_name().as_ref() == b"Relationship"
                    && remove_relationship(
                        &attributes(&reader, &start, path)?,
                        removed,
                        content_types,
                        path,
                    );
                if !remove {
                    write_start(&mut writer, start.into_owned(), true, path)?;
                }
            }
            Event::DocType(_) => return Err(format!("DTD is forbidden in {path}")),
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => return Ok(writer.into_inner()),
            other => write(&mut writer, other, path)?,
        }
    }
}

fn remove_relationship(
    attributes: &[(String, String)],
    removed: &HashSet<String>,
    content_types: Option<&ContentTypes>,
    relationship_path: &str,
) -> bool {
    let target = attribute_value(attributes, "Target").unwrap_or_default();
    let target_mode = attribute_value(attributes, "TargetMode").unwrap_or_default();
    let relationship_type = attribute_value(attributes, "Type").unwrap_or_default();
    target_mode.trim().eq_ignore_ascii_case("External")
        || external_target(target)
        || encoded_path_delimiter(target)
        || dangerous_relationship_type(relationship_type)
        || resolve_relationship_target(relationship_path, target).is_some_and(|target| {
            removed.contains(&target) || dangerous_part(&target, content_types)
        })
}

fn dangerous_part(path: &str, content_types: Option<&ContentTypes>) -> bool {
    content_types
        .and_then(|types| types.content_type_for(path))
        .map_or_else(|| dangerous_path(path), dangerous_content_type)
}

fn sanitize_workbook_sheets(
    parts: &mut [(String, Vec<u8>)],
    removed: &mut HashSet<String>,
    content_types: Option<&ContentTypes>,
    xml_budget: &mut XmlBudget,
) -> Result<(), String> {
    let part_names = parts
        .iter()
        .map(|(path, _)| normalize_part_name(path).into_owned())
        .collect();
    let workbook_path = main_document_part(parts, &part_names, xml_budget)
        .map(|main| main.part_name)
        .unwrap_or_else(|_| "xl/workbook.xml".to_owned());
    let (directory, filename) = workbook_path
        .rsplit_once('/')
        .unwrap_or(("", &workbook_path));
    let relationships_path = if directory.is_empty() {
        format!("_rels/{filename}.rels")
    } else {
        format!("{directory}/_rels/{filename}.rels")
    };
    let Some((path, bytes)) = parts
        .iter()
        .find(|(path, _)| normalize_part_name(path).as_ref() == relationships_path)
    else {
        return Ok(());
    };
    validate_xml_limits(bytes, path, xml_budget)?;
    let mut reader = NsReader::from_reader(bytes.as_slice());
    let mut kept_by_id = BTreeMap::new();
    let mut removed_macro_sheets = Vec::new();
    let mut calc_chains = Vec::new();
    let mut root_seen = false;
    let mut root_valid = false;
    let mut depth = 0;
    loop {
        let (namespace, event) = read_decoded_namespace_event(&mut reader)
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                if depth == 0 {
                    root_valid = !root_seen
                        && start.local_name().as_ref() == b"Relationships"
                        && is_relationships_namespace(&namespace);
                    root_seen = true;
                }
                if depth == 1
                    && start.local_name().as_ref() == b"Relationship"
                    && is_relationships_namespace(&namespace)
                {
                    let values = attributes(&reader, start, path)?;
                    let is_removed = remove_relationship(&values, removed, content_types, path);
                    let relationship_type = attribute_value(&values, "Type")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let target = attribute_value(&values, "Target")
                        .and_then(|target| resolve_relationship_target(path, target));
                    let macro_sheet = relationship_type.contains("macrosheet")
                        || target.as_deref().is_some_and(|target| {
                            target.contains("/macrosheets/")
                                || content_types
                                    .and_then(|types| types.content_type_for(target))
                                    .is_some_and(|value| {
                                        value.to_ascii_lowercase().contains("macrosheet")
                                    })
                        });
                    if !is_removed && relationship_type.ends_with("/calcchain") {
                        calc_chains.extend(target);
                    }
                    // Id-less relationships cannot be referenced by a sheet.
                    if let Some(id) = attribute_value(&values, "Id") {
                        let kept = kept_by_id.entry(id.to_owned()).or_insert(0_usize);
                        if !is_removed {
                            *kept += 1;
                        } else if macro_sheet {
                            removed_macro_sheets.push(id.to_owned());
                        }
                    }
                }
                if matches!(event, Event::Start(_)) {
                    depth += 1;
                }
            }
            Event::End(_) => depth -= 1,
            Event::Eof => break,
            _ => {}
        }
    }
    let relationships: BTreeMap<_, _> = kept_by_id
        .into_iter()
        .map(|(id, kept)| {
            let relationship = match kept {
                0 => SheetRelationship::Removed,
                1 => SheetRelationship::Kept,
                _ => SheetRelationship::Ambiguous,
            };
            (id, relationship)
        })
        .collect();
    if !removed_macro_sheets
        .iter()
        .any(|id| matches!(relationships.get(id), Some(SheetRelationship::Removed)))
    {
        return Ok(());
    }
    let workbook = parts
        .iter()
        .position(|(path, _)| normalize_part_name(path).as_ref() == workbook_path)
        .ok_or_else(|| format!("missing workbook part: {workbook_path}"))?;
    let (workbook_name, xml) = &parts[workbook];
    if !rewrites_sheet_entries(xml, workbook_name, &relationships, xml_budget)? {
        return Ok(());
    }
    let Some(sheets) = workbook_sheet_map(xml, workbook_name, &relationships, xml_budget)? else {
        return Ok(());
    };
    if !root_valid {
        return Err(format!("invalid relationships in {path}"));
    }
    parts[workbook].1 = rewrite_workbook_sheets(xml, workbook_name, &sheets)?;
    // Calc chain entries name sheet ids; spreadsheet apps rebuild a missing chain.
    removed.extend(calc_chains);
    Ok(())
}

enum SheetRelationship {
    Kept,
    Removed,
    Ambiguous,
}

#[derive(Clone, Copy)]
enum WorkbookElement {
    Sheet,
    DefinedName,
    View,
    // Outside its list; only a rewrite rejects it.
    Misplaced,
    Other,
}

fn is_spreadsheet_namespace(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(namespace)
        if matches!(namespace.0, b"http://schemas.openxmlformats.org/spreadsheetml/2006/main" | b"http://purl.oclc.org/ooxml/spreadsheetml/main"))
}

fn is_markup_compatibility_namespace(namespace: &ResolveResult<'_>) -> bool {
    matches!(namespace, ResolveResult::Bound(namespace)
        if namespace.0 == MARKUP_COMPATIBILITY_NAMESPACE)
}

struct WorkbookReader<'a> {
    reader: NsReader<&'a [u8]>,
    stack: Vec<Vec<u8>>,
    root_seen: bool,
    sheets_seen: bool,
}

impl<'a> WorkbookReader<'a> {
    fn new(xml: &'a [u8]) -> Self {
        Self {
            reader: NsReader::from_reader(xml),
            stack: Vec::new(),
            root_seen: false,
            sheets_seen: false,
        }
    }

    fn read_event(&mut self, path: &str) -> Result<(Event<'a>, WorkbookElement), String> {
        let (namespace, event) = read_decoded_namespace_event(&mut self.reader)
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        let mut element = WorkbookElement::Other;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                let spreadsheet = is_spreadsheet_namespace(&namespace);
                if matches!(&namespace, ResolveResult::Unknown(_)) {
                    return Err(format!("unbound workbook namespace in {path}"));
                }
                let local = start.local_name();
                if self.stack.is_empty() {
                    if self.root_seen || !spreadsheet || local.as_ref() != b"workbook" {
                        return Err(format!("invalid workbook root in {path}"));
                    }
                    self.root_seen = true;
                }
                if spreadsheet {
                    let parent = self.stack.last().map(Vec::as_slice);
                    if self.stack.len() == 1 && local.as_ref() == b"sheets" {
                        if self.sheets_seen {
                            return Err(format!("duplicate workbook sheets in {path}"));
                        }
                        self.sheets_seen = true;
                    }
                    element = match (self.stack.len(), parent, local.as_ref()) {
                        (2, Some(b"sheets"), b"sheet") => WorkbookElement::Sheet,
                        (2, Some(b"definedNames"), b"definedName") => WorkbookElement::DefinedName,
                        (2, Some(b"bookViews"), b"workbookView") => WorkbookElement::View,
                        (_, _, b"sheet") => {
                            return Err(format!("unexpected workbook element in {path}"));
                        }
                        (_, _, b"definedName" | b"workbookView") => WorkbookElement::Misplaced,
                        _ => WorkbookElement::Other,
                    };
                }
                if matches!(event, Event::Start(_)) {
                    self.stack.push(if spreadsheet {
                        local.as_ref().to_vec()
                    } else {
                        Vec::new()
                    });
                }
            }
            Event::End(_) => {
                self.stack.pop();
            }
            Event::Text(text) if self.stack.is_empty() && !xml_whitespace(text.as_ref()) => {
                return Err(format!("text outside workbook root in {path}"));
            }
            Event::CData(_) if self.stack.is_empty() => {
                return Err(format!("CDATA outside workbook root in {path}"));
            }
            Event::Eof if !self.root_seen || !self.sheets_seen || !self.stack.is_empty() => {
                return Err(format!("incomplete workbook in {path}"));
            }
            _ => {}
        }
        Ok((event, element))
    }
}

// Only relationship ids are decoded; other attribute values stay unread.
fn sheet_relationship_ids(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    path: &str,
) -> Result<Vec<String>, String> {
    let mut ids = Vec::new();
    for attribute in start.attributes() {
        let attribute = attribute.map_err(|error| format!("invalid XML in {path}: {error}"))?;
        let (namespace, local) = reader.resolver().resolve_attribute(attribute.key);
        if local.as_ref() == b"id"
            && matches!(namespace, ResolveResult::Bound(namespace) if matches!(namespace.0, b"http://schemas.openxmlformats.org/officeDocument/2006/relationships" | b"http://purl.oclc.org/ooxml/officeDocument/relationships"))
        {
            let id = attribute
                .decoded_and_normalized_value(XmlVersion::Implicit1_0, reader.decoder())
                .map_err(|error| format!("invalid XML in {path}: {error}"))?;
            ids.push(id.into_owned());
        }
    }
    Ok(ids)
}

fn workbook_sheet_id(
    reader: &NsReader<&[u8]>,
    start: &BytesStart<'_>,
    path: &str,
) -> Result<String, String> {
    let mut ids = sheet_relationship_ids(reader, start, path)?.into_iter();
    let id = ids
        .next()
        .ok_or_else(|| format!("sheet missing relationship id in {path}"))?;
    if ids.next().is_some() {
        return Err(format!("duplicate sheet relationship in {path}"));
    }
    Ok(id)
}

// Lenient: any `<sheet>` at any depth or namespace may name a removed id. Sheet-indexed
// entries under markup compatibility keep the workbook as it is.
fn rewrites_sheet_entries(
    xml: &[u8],
    path: &str,
    relationships: &BTreeMap<String, SheetRelationship>,
    xml_budget: &mut XmlBudget,
) -> Result<bool, String> {
    validate_xml_limits(xml, path, xml_budget)?;
    let mut reader = NsReader::from_reader(xml);
    let mut depth = 0_usize;
    let mut compatibility_depth = None;
    let mut names_removed = false;
    loop {
        let (namespace, event) = read_decoded_namespace_event(&mut reader)
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        match &event {
            Event::Start(start) | Event::Empty(start) => {
                let spreadsheet = is_spreadsheet_namespace(&namespace);
                let compatibility = is_markup_compatibility_namespace(&namespace);
                let local = start.local_name();
                if compatibility_depth.is_some()
                    && spreadsheet
                    && matches!(local.as_ref(), b"sheet" | b"definedName" | b"workbookView")
                {
                    return Ok(false);
                }
                if !names_removed && local.as_ref() == b"sheet" {
                    names_removed =
                        sheet_relationship_ids(&reader, start, path)?
                            .iter()
                            .any(|id| {
                                matches!(relationships.get(id), Some(SheetRelationship::Removed))
                            });
                }
                if matches!(event, Event::Start(_)) {
                    if compatibility && compatibility_depth.is_none() {
                        compatibility_depth = Some(depth);
                    }
                    depth += 1;
                }
            }
            Event::End(_) => {
                depth -= 1;
                if compatibility_depth == Some(depth) {
                    compatibility_depth = None;
                }
            }
            Event::Eof => return Ok(names_removed),
            _ => {}
        }
    }
}

// Each `<sheet>` mapped to its index after removal; None when no sheet is removed.
fn workbook_sheet_map(
    xml: &[u8],
    path: &str,
    relationships: &BTreeMap<String, SheetRelationship>,
    xml_budget: &mut XmlBudget,
) -> Result<Option<Vec<Option<usize>>>, String> {
    validate_xml_limits(xml, path, xml_budget)?;
    let mut reader = WorkbookReader::new(xml);
    let mut sheets = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut remaining = 0;
    loop {
        let (event, element) = reader.read_event(path)?;
        match event {
            Event::Start(start) | Event::Empty(start)
                if matches!(element, WorkbookElement::Sheet) =>
            {
                let id = workbook_sheet_id(&reader.reader, &start, path)?;
                if !seen_ids.insert(id.clone()) {
                    return Err(format!("duplicate sheet relationship in {path}"));
                }
                let removed = match relationships.get(&id) {
                    Some(SheetRelationship::Kept) => false,
                    Some(SheetRelationship::Removed) => true,
                    Some(SheetRelationship::Ambiguous) => {
                        return Err(format!("ambiguous sheet relationship in {path}"));
                    }
                    None => return Err(format!("unknown sheet relationship in {path}")),
                };
                if removed {
                    sheets.push(None);
                } else {
                    sheets.push(Some(remaining));
                    remaining += 1;
                }
            }
            Event::Eof => break,
            _ => {}
        }
    }
    if remaining == sheets.len() {
        return Ok(None);
    }
    if remaining == 0 {
        return Err(format!("no remaining workbook sheets in {path}"));
    }
    Ok(Some(sheets))
}

fn rewrite_workbook_sheets(
    xml: &[u8],
    path: &str,
    sheets: &[Option<usize>],
) -> Result<Vec<u8>, String> {
    // A view on a removed sheet moves to the next kept one: the count of kept sheets before it.
    let mut kept_before = Vec::with_capacity(sheets.len());
    let mut remaining = 0;
    for sheet in sheets {
        kept_before.push(remaining);
        remaining += usize::from(sheet.is_some());
    }
    let mut reader = WorkbookReader::new(xml);
    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    let mut sheet_index = 0;
    let mut skip_depth = 0;
    loop {
        let (event, element) = reader.read_event(path)?;
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth -= 1,
                _ => {}
            }
            continue;
        }
        let empty = matches!(event, Event::Empty(_));
        match event {
            Event::Start(start) | Event::Empty(start) => {
                let mut values = attributes(&reader.reader, &start, path)?;
                let remove = match element {
                    WorkbookElement::Sheet => {
                        let remove = sheets[sheet_index].is_none();
                        sheet_index += 1;
                        remove
                    }
                    WorkbookElement::DefinedName => {
                        if let Some(index) =
                            values.iter_mut().find(|(key, _)| key == "localSheetId")
                        {
                            let mapped = workbook_sheet_index(&index.1, sheets, path)?;
                            if let Some(mapped) = mapped {
                                index.1 = mapped.to_string();
                                false
                            } else {
                                true
                            }
                        } else {
                            false
                        }
                    }
                    WorkbookElement::View => {
                        for (key, value) in &mut values {
                            if matches!(key.as_str(), "activeTab" | "firstSheet") {
                                let mapped = value
                                    .parse::<usize>()
                                    .ok()
                                    .and_then(|index| kept_before.get(index))
                                    .ok_or_else(|| {
                                        format!("invalid workbook sheet index in {path}")
                                    })?;
                                *value = (*mapped).min(remaining - 1).to_string();
                            }
                        }
                        false
                    }
                    WorkbookElement::Misplaced => {
                        return Err(format!("unexpected workbook element in {path}"));
                    }
                    WorkbookElement::Other => false,
                };
                if remove {
                    if !empty {
                        skip_depth = 1;
                    }
                } else {
                    let mut output = start.into_owned();
                    output.clear_attributes();
                    for (key, value) in values {
                        output.push_attribute((key.as_str(), value.as_str()));
                    }
                    write_start(&mut writer, output, empty, path)?;
                }
            }
            Event::Eof => return Ok(writer.into_inner()),
            other => write(&mut writer, other, path)?,
        }
    }
}

fn workbook_sheet_index(
    value: &str,
    sheets: &[Option<usize>],
    path: &str,
) -> Result<Option<usize>, String> {
    value
        .parse::<usize>()
        .ok()
        .and_then(|index| sheets.get(index).copied())
        .ok_or_else(|| format!("invalid workbook sheet index in {path}"))
}

fn neutralize_fields(
    xml: &[u8],
    path: &str,
    xml_budget: &mut XmlBudget,
) -> Result<Vec<u8>, String> {
    let needs_validation = xml_budget.needs_validation(path);
    let mut reader = Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut writer = Writer::new(Vec::with_capacity(xml.len()));
    let mut stack = Vec::new();
    let mut skip_depth = 0_usize;
    let mut depth = 0_usize;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        if needs_validation {
            validate_xml_event(&event, path, xml_budget, &mut depth)?;
        }
        if skip_depth > 0 {
            match event {
                Event::Start(_) => skip_depth += 1,
                Event::End(_) => skip_depth -= 1,
                Event::Eof => return Err(format!("unexpected EOF in {path}")),
                _ => {}
            }
            continue;
        }
        match event {
            Event::Start(start) => {
                let local =
                    String::from_utf8_lossy(start.name().local_name().as_ref()).into_owned();
                if dangerous_element(&local) {
                    skip_depth = 1;
                    continue;
                }
                let output = if local == "fldSimple" {
                    neutralize_instruction_attribute(&reader, start, path)?
                } else {
                    start.into_owned()
                };
                stack.push(local);
                write_start(&mut writer, output, false, path)?;
            }
            Event::Empty(start) => {
                let local = start.name().local_name();
                if dangerous_element(&String::from_utf8_lossy(local.as_ref())) {
                    continue;
                }
                let output = if local.as_ref() == b"fldSimple" {
                    neutralize_instruction_attribute(&reader, start, path)?
                } else {
                    start.into_owned()
                };
                write_start(&mut writer, output, true, path)?;
            }
            Event::End(end) => {
                stack.pop();
                write(&mut writer, Event::End(end), path)?;
            }
            Event::Text(_) if stack.last().is_some_and(|name| field_element(name)) => {
                write(&mut writer, Event::Text(BytesText::new("0")), path)?;
            }
            Event::CData(_) if stack.last().is_some_and(|name| field_element(name)) => {
                write(&mut writer, Event::CData(BytesCData::new("0")), path)?;
            }
            Event::GeneralRef(_) if stack.last().is_some_and(|name| field_element(name)) => {
                write(&mut writer, Event::Text(BytesText::new("0")), path)?;
            }
            Event::DocType(_) => return Err(format!("DTD is forbidden in {path}")),
            Event::Comment(_) | Event::PI(_) => {}
            Event::Eof => return Ok(writer.into_inner()),
            other => write(&mut writer, other, path)?,
        }
    }
}

fn neutralize_instruction_attribute(
    reader: &Reader<&[u8]>,
    start: BytesStart<'_>,
    path: &str,
) -> Result<BytesStart<'static>, String> {
    let mut output = start.into_owned();
    let values = attributes(reader, &output, path)?;
    output.clear_attributes();
    for (key, value) in values {
        let value = if attribute_local(&key) == "instr" {
            "0"
        } else {
            &value
        };
        output.push_attribute((key.as_str(), value));
    }
    Ok(output)
}

fn field_element(name: &str) -> bool {
    matches!(
        name,
        "instrText" | "delInstrText" | "f" | "formula" | "formula1" | "formula2"
    )
}

fn dangerous_element(name: &str) -> bool {
    matches!(
        name,
        "ddeLink" | "object" | "oleLink" | "oleObject" | "OLEObject" | "oleObj" | "control"
    )
}

fn attributes(
    reader: &Reader<&[u8]>,
    start: &BytesStart<'_>,
    path: &str,
) -> Result<Vec<(String, String)>, String> {
    start
        .attributes()
        .map(|attribute| {
            let attribute = attribute.map_err(|error| format!("invalid XML in {path}: {error}"))?;
            let key = String::from_utf8_lossy(attribute.key.as_ref()).into_owned();
            let value = attribute
                .decoded_and_normalized_value(XmlVersion::Implicit1_0, reader.decoder())
                .map_err(|error| format!("invalid XML in {path}: {error}"))?
                .into_owned();
            Ok((key, value))
        })
        .collect()
}

fn attribute_value<'a>(attributes: &'a [(String, String)], expected: &str) -> Option<&'a str> {
    attributes
        .iter()
        .find(|(name, _)| name == expected)
        .map(|(_, value)| value.as_str())
}

fn attribute_local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn dangerous_path(path: &str) -> bool {
    let path: Cow<'_, str> =
        if path.contains('\\') || path.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(path.replace('\\', "/").to_ascii_lowercase())
        } else {
            Cow::Borrowed(path)
        };
    path.ends_with("vbaproject.bin")
        || path.ends_with("vbaprojectsignature.bin")
        || path.ends_with("vbaprojectsignatureagile.bin")
        || path.ends_with("vbaprojectsignaturev3.bin")
        || path.ends_with("vbadata.xml")
        || path.contains("/macrosheets/")
        || path.contains("/embeddings/")
        || path.contains("/activex/")
        || path.contains("/oleobject")
}

fn dangerous_content_type(content_type: &str) -> bool {
    let content_type = content_type.to_ascii_lowercase();
    content_type.contains("vbaproject")
        || content_type.contains("vbadata")
        || content_type.contains("macrosheet")
        || content_type.contains("oleobject")
        || content_type.contains("activex")
        || content_type.contains("ms-package")
}

fn dangerous_relationship_type(relationship_type: &str) -> bool {
    let relationship_type = relationship_type.to_ascii_lowercase();
    relationship_type.contains("vbaproject")
        || relationship_type.contains("macrosheet")
        || relationship_type.contains("oleobject")
        || relationship_type.ends_with("/package")
        || relationship_type.contains("activex")
        || relationship_type.ends_with("/control")
}

fn external_target(target: &str) -> bool {
    let target = target.trim();
    let mut prefix = target.bytes();
    let network_target = prefix
        .next()
        .is_some_and(|byte| matches!(byte, b'/' | b'\\'))
        && prefix
            .next()
            .is_some_and(|byte| matches!(byte, b'/' | b'\\'));
    network_target
        || target.split_once(':').is_some_and(|(scheme, _)| {
            let mut bytes = scheme.bytes();
            bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
                && bytes
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        })
}

// OPC part names never percent-encode a separator or a dot, and readers disagree on where such
// a target points.
fn encoded_path_delimiter(target: &str) -> bool {
    target.as_bytes().windows(3).any(|window| {
        window[0] == b'%'
            && matches!(
                (window[1], window[2].to_ascii_uppercase()),
                (b'2', b'E' | b'F') | (b'5', b'C')
            )
    })
}

#[derive(Default)]
struct XmlBudget {
    events: usize,
    attribute_bytes: usize,
    validated_parts: HashSet<String>,
}

impl XmlBudget {
    fn needs_validation(&self, path: &str) -> bool {
        !self
            .validated_parts
            .contains(normalize_part_name(path).as_ref())
    }
}

fn validate_xml_limits(xml: &[u8], path: &str, budget: &mut XmlBudget) -> Result<(), String> {
    if !budget.needs_validation(path) {
        return Ok(());
    }
    let mut reader = Reader::from_reader(xml);
    let mut depth = 0_usize;
    loop {
        let event = reader
            .read_event()
            .map_err(|error| format!("invalid XML in {path}: {error}"))?;
        let done = matches!(event, Event::Eof);
        validate_xml_event(&event, path, budget, &mut depth)?;
        if done {
            return Ok(());
        }
    }
}

fn validate_xml_event(
    event: &Event<'_>,
    path: &str,
    budget: &mut XmlBudget,
    depth: &mut usize,
) -> Result<(), String> {
    budget.events = budget
        .events
        .checked_add(1)
        .ok_or_else(|| format!("package XML event limit exceeded in {path}"))?;
    if budget.events > MAX_PACKAGE_XML_EVENTS {
        return Err(format!("package XML event limit exceeded in {path}"));
    }
    match event {
        Event::Start(start) => {
            validate_xml_attributes(start, path, budget)?;
            *depth += 1;
            if *depth > MAX_XML_DEPTH {
                return Err(format!("XML depth limit exceeded in {path}"));
            }
        }
        Event::Empty(start) => {
            validate_xml_attributes(start, path, budget)?;
            if *depth >= MAX_XML_DEPTH {
                return Err(format!("XML depth limit exceeded in {path}"));
            }
        }
        Event::End(_) => {
            if *depth == 0 {
                return Err(format!("unexpected closing element in {path}"));
            }
            *depth -= 1;
        }
        Event::DocType(_) => return Err(format!("DTD is forbidden in {path}")),
        Event::Eof => {
            if *depth != 0 {
                return Err(format!("unexpected EOF in {path}"));
            }
            budget
                .validated_parts
                .insert(normalize_part_name(path).into_owned());
        }
        _ => {}
    }
    Ok(())
}

fn validate_xml_attributes(
    start: &BytesStart<'_>,
    path: &str,
    budget: &mut XmlBudget,
) -> Result<(), String> {
    let mut bytes = 0_usize;
    for (index, attribute) in start.attributes().enumerate() {
        if index >= MAX_XML_ATTRIBUTES_PER_ELEMENT {
            return Err(format!("XML attribute count limit exceeded in {path}"));
        }
        let attribute = attribute.map_err(|error| format!("invalid XML in {path}: {error}"))?;
        bytes = bytes
            .checked_add(attribute.key.as_ref().len() + attribute.value.as_ref().len())
            .ok_or_else(|| format!("XML attribute byte limit exceeded in {path}"))?;
        if bytes > MAX_XML_ATTRIBUTE_BYTES_PER_ELEMENT {
            return Err(format!("XML attribute byte limit exceeded in {path}"));
        }
        budget.attribute_bytes = budget
            .attribute_bytes
            .checked_add(attribute.key.as_ref().len() + attribute.value.as_ref().len())
            .ok_or_else(|| format!("package XML attribute byte limit exceeded in {path}"))?;
        if budget.attribute_bytes > MAX_PACKAGE_XML_ATTRIBUTE_BYTES {
            return Err(format!(
                "package XML attribute byte limit exceeded in {path}"
            ));
        }
    }
    Ok(())
}

fn resolve_relationship_target(relationship_path: &str, target: &str) -> Option<String> {
    resolve_target(relationship_path, target).map(|(target, _)| target)
}

// RFC 3986 dot segments: `..` at the package root stays there; the flag reports such a climb.
fn resolve_target(relationship_path: &str, target: &str) -> Option<(String, bool)> {
    if target.is_empty() || external_target(target) {
        return None;
    }
    let clean_target = target
        .split(['?', '#'])
        .next()
        .unwrap_or_default()
        .replace('\\', "/");
    let mut segments = if clean_target.starts_with('/') {
        Vec::new()
    } else {
        relationship_base(relationship_path)
    };
    let mut climbed = false;
    for segment in clean_target
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
    {
        if segment == ".." {
            climbed |= segments.pop().is_none();
        } else {
            segments.push(segment.to_owned());
        }
    }
    Some((segments.join("/").to_ascii_lowercase(), climbed))
}

// `<dir>/_rels/<name>.rels` describes `<dir>/<name>`; relative targets resolve against `<dir>`.
fn relationship_base(relationship_path: &str) -> Vec<String> {
    let mut segments: Vec<String> = relationship_path
        .split(['/', '\\'])
        .filter(|segment| !segment.is_empty())
        .map(str::to_owned)
        .collect();
    segments.pop();
    if segments
        .last()
        .is_some_and(|segment| segment.eq_ignore_ascii_case("_rels"))
    {
        segments.pop();
    }
    segments
}

fn normalize_part_name(path: &str) -> Cow<'_, str> {
    if !path.starts_with('/')
        && !path.contains('\\')
        && !path.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return Cow::Borrowed(path);
    }
    Cow::Owned(
        path.replace('\\', "/")
            .trim_start_matches('/')
            .to_ascii_lowercase(),
    )
}

fn is_xml_part(path: &str) -> bool {
    path.ends_with(".xml") || path.ends_with(".vml")
}

fn is_xml_content_type(content_type: &str) -> bool {
    let content_type = content_type
        .split_once(';')
        .map_or(content_type, |(content_type, _)| content_type)
        .trim();
    content_type.eq_ignore_ascii_case("application/xml")
        || content_type.eq_ignore_ascii_case("text/xml")
        || content_type.to_ascii_lowercase().ends_with("+xml")
}

fn is_relationships_content_type(content_type: &str) -> bool {
    content_type
        .trim()
        .eq_ignore_ascii_case("application/vnd.openxmlformats-package.relationships+xml")
}

fn write_start(
    writer: &mut Writer<Vec<u8>>,
    start: BytesStart<'_>,
    empty: bool,
    path: &str,
) -> Result<(), String> {
    if empty {
        write(writer, Event::Empty(start), path)
    } else {
        write(writer, Event::Start(start), path)
    }
}

fn write(writer: &mut Writer<Vec<u8>>, event: Event<'_>, path: &str) -> Result<(), String> {
    writer
        .write_event(event)
        .map_err(|error| format!("writing sanitized XML for {path}: {error}"))
}

