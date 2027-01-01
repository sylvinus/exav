// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use indexmap::IndexMap;
use serde::Serialize;
use serde_json::Value;

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::comments::Comment;
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::paragraph_identity::{Tag, attribute, parse_paragraph_id, tags, unescaped};
use crate::docx_parse::relationships::parse_relationships;
use crate::docx_parse::s8::{find_part, parse_comment_part};
use crate::docx_parse::styles::StyleMap;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, parse_javascript_integer_prefix, parse_xml, parse_xml_strict};

use super::xml_writer::{js_number};

