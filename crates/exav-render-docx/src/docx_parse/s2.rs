// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S2 package and leaf projection.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::docx_parse::borders::{Borders, parse_paragraph_borders};
use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::fonts::{FontTable, parse_font_table};
use crate::docx_parse::scalars::{ColorValue, ShadingProperties, parse_color_value, parse_shading_properties};
use crate::docx_parse::settings::is_valid_utf8_xml_text;
use crate::docx_parse::settings::{DocumentSettings, parse_settings};
use crate::docx_parse::tabs::{TabStop};
use crate::docx_parse::theme::{Theme, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, XmlNode, parse_xml};

