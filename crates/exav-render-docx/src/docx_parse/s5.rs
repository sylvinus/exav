// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S5 run and inline projection.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::inline::{BookmarkEnd, BookmarkStart, Hyperlink, InlineNode, RunProjection, SdtProperties, SimpleField, has_bookmark_id, parse_bookmark_end, parse_bookmark_start, parse_hyperlink, parse_inline_container, parse_run, parse_sdt_properties, parse_simple_field};
use crate::docx_parse::relationships::{RelationshipMap, parse_relationships};
use crate::docx_parse::settings::{is_valid_utf8_xml_text, parse_settings};
use crate::docx_parse::styles::{DocDefaults, StyleMap, parse_style_definitions};
use crate::docx_parse::theme::{apply_theme_font_lang, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

