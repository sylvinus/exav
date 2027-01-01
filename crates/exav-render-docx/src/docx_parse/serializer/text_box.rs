// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::docx_parse::block::BlockContent;
use crate::docx_parse::shape::Shape;
use crate::docx_parse::text_box::content_paths;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, XmlNode, parse_xml};

use super::s13::element_span;
