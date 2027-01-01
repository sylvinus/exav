// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::rc::Rc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::docx_parse::paragraph_identity::{Tag, tags, unescaped};
use crate::docx_parse::section::{SectionProperties, parse_section_properties};
use crate::docx_parse::xml::{ParseBudget, ParseLimits, parse_xml_strict};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SectionEdits {
    #[serde(default)]
    pub only_sections: bool,
    pub sha256: String,
    pub edits: Vec<SectionEdit>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SectionEdit {
    pub paragraph: Option<usize>,
    /// When set, `paragraph` counts only the body's own paragraphs, of which the written body
    /// must hold exactly this many.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_paragraphs: Option<usize>,
    pub donor: Option<usize>,
    pub properties: Value,
}

