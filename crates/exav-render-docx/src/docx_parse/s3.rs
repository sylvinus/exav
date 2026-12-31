// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S3 styles and numbering projection.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::numbering::{ListLevel, ListRendering, NumberingDefinitions, NumberingMap, compute_list_rendering, parse_numbering};
use crate::docx_parse::settings::parse_settings;
use crate::docx_parse::styles::{Style, StyleDefinitions, StyleMap, get_default_character_style, get_default_paragraph_style, parse_style_definitions};
use crate::docx_parse::theme::{apply_theme_font_lang, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits};

