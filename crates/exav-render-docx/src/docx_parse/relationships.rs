// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Typed, insertion-preserving OPC relationship parsing.

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::docx_parse::canonical::{CanonicalValue, canonical_sha256, to_canonical_bytes};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, parse_xml};

pub type RelationshipMap = IndexMap<String, Relationship>;

pub mod relationship_types {
    pub const HEADER: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/header";
    pub const FOOTER: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer";
    pub const SETTINGS: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings";
    pub const CHART: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/chart";
    pub const OFFICE_DOCUMENT: &str =
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Relationship {
    pub id: String,
    #[serde(rename = "type")]
    pub relationship_type: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_mode: Option<TargetMode>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetMode {
    External,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelationshipTarget {
    Internal(String),
    External(String),
}

pub fn parse_relationships(
    xml: &[u8],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<RelationshipMap, ParseError> {
    let mut relationships = RelationshipMap::new();
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(relationships);
    }
    let document = parse_xml(xml, part, budget)?;
    let Some(root) = document.root() else {
        return Ok(relationships);
    };

    for child in root.child_elements() {
        if !child.name.ends_with("Relationship") && !child.name.contains(":Relationship") {
            continue;
        }
        budget.charge_relationship(part)?;
        let id = child.attribute(None, "Id").unwrap_or_default();
        let relationship_type = child.attribute(None, "Type").unwrap_or_default();
        let target = child.attribute(None, "Target").unwrap_or_default();
        if id.is_empty() || relationship_type.is_empty() || target.is_empty() {
            continue;
        }
        let target_mode = match child.attribute(None, "TargetMode") {
            Some("External") => Some(TargetMode::External),
            Some("Internal") => Some(TargetMode::Internal),
            _ => None,
        };
        relationships.insert(
            id.to_owned(),
            Relationship {
                id: id.to_owned(),
                relationship_type: relationship_type.to_owned(),
                target: target.to_owned(),
                target_mode,
            },
        );
    }
    Ok(relationships)
}

/// The main document part `_rels/.rels` names, `word/document.xml` when it names none.
pub fn office_document_path(
    parts: &[(String, Vec<u8>)],
    budget: &mut ParseBudget<'_>,
) -> Result<String, ParseError> {
    let Some((path, xml)) = parts.iter().find(|(path, _)| path == "_rels/.rels") else {
        return Ok("word/document.xml".to_owned());
    };
    let relationships = parse_relationships(xml, path, budget)?;
    let Some(relationship) = relationships.values().find(|relationship| {
        relationship.relationship_type == relationship_types::OFFICE_DOCUMENT
            || relationship.relationship_type
                == "http://purl.oclc.org/ooxml/officeDocument/relationships/officeDocument"
    }) else {
        return Ok("word/document.xml".to_owned());
    };
    let RelationshipTarget::Internal(target) = resolve_relationship_target(path, relationship)?
    else {
        return Err(ParseError::Relationship {
            part: path.clone(),
            message: "officeDocument target must be internal".to_owned(),
        });
    };
    if !parts.iter().any(|(path, _)| path == &target) {
        return Err(ParseError::Container(format!(
            "not a Word document: main document part is missing: {target}"
        )));
    }
    Ok(target)
}

pub(crate) fn relationship_part_path(part: &str) -> String {
    match part.rsplit_once('/') {
        Some((directory, name)) => format!("{directory}/_rels/{name}.rels"),
        None => format!("_rels/{part}.rels"),
    }
}

pub fn resolve_target<'a>(map: &'a RelationshipMap, id: &str) -> Option<&'a str> {
    map.get(id).map(|relationship| relationship.target.as_str())
}

/// Resolve an OPC target while rejecting traversal above the package root.
pub fn resolve_relative_path(base_path: &str, target: &str) -> Result<String, ParseError> {
    if target.contains('\0') || has_drive_prefix(target) {
        return Err(unsafe_relationship(base_path, target));
    }
    let target = target.replace('\\', "/");
    let absolute = target.starts_with('/');
    let mut directory = if absolute {
        Vec::new()
    } else {
        relationship_base_directory(base_path)
    };

    for part in target.trim_start_matches('/').split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || is_percent_encoded_parent(part) {
            if directory.pop().is_none() {
                return Err(unsafe_relationship(base_path, &target));
            }
        } else {
            directory.push(part.to_owned());
        }
    }
    Ok(directory.join("/"))
}

pub fn resolve_relationship_target(
    base_path: &str,
    relationship: &Relationship,
) -> Result<RelationshipTarget, ParseError> {
    if relationship.target_mode == Some(TargetMode::External) {
        // External targets are inert data. This crate deliberately has no HTTP
        // client, filesystem resolver, or callback that could dereference one.
        return Ok(RelationshipTarget::External(relationship.target.clone()));
    }
    resolve_relative_path(base_path, &relationship.target).map(RelationshipTarget::Internal)
}

fn relationship_base_directory(base_path: &str) -> Vec<String> {
    let normalized = base_path.replace('\\', "/");
    let directory = normalized
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    let directory = directory
        .strip_suffix("/_rels")
        .or_else(|| (directory == "_rels").then_some(""))
        .unwrap_or(directory);
    directory
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .map(str::to_owned)
        .collect()
}

fn has_drive_prefix(path: &str) -> bool {
    path.as_bytes().get(1) == Some(&b':')
}

fn is_percent_encoded_parent(part: &str) -> bool {
    matches!(
        part.to_ascii_lowercase().as_str(),
        "%2e%2e" | "%2e." | ".%2e"
    )
}

fn unsafe_relationship(part: &str, target: &str) -> ParseError {
    ParseError::Relationship {
        part: part.to_owned(),
        message: format!("unsafe internal target path {target:?}"),
    }
}

