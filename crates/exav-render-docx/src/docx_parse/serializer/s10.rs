// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S10 serializer wire and canonical XML-event stream.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::docx_parse::borders::BorderSpec;
use crate::docx_parse::formatting::ConditionalFormatStyle;
use crate::docx_parse::numbering::NumberingDefinitions;
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::section::SectionProperties;
use crate::docx_parse::table::Table;
use crate::docx_parse::vml::Watermark;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, XmlNode, parse_xml};

use super::raw::CONTENT_FRAGMENT_PREFIX;
/// Injected serializer seed and clock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SerializerDeterminism {
    pub seed: String,
    pub now: String,
}

impl SerializerDeterminism {
}

