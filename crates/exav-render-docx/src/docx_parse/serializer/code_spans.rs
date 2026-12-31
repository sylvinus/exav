// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashMap;
use std::hash::Hash;

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::formatting::TextFormatting;
use crate::docx_parse::inline::{InlineNode, RunContent};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::paragraph_identity::{attribute, paragraph_occurrences, parse_paragraph_id, tags, unescaped};
use crate::docx_parse::xml::{ParseBudget, ParseLimits, XmlElement, XmlNode, local_name, parse_xml_strict};

