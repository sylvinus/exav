// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S6 body projection.

use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx_parse::block::{BlockContent, StoryParser};
use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::chart::parse_chart_parts;
use crate::docx_parse::document::{DocumentBody, extract_all_template_variables};
use crate::docx_parse::inline::{InlineNode, Run, RunContent, StructuredFieldContent, StructuredFieldTree};
use crate::docx_parse::numbering::parse_numbering;
use crate::docx_parse::paragraph::{HexIdAllocator, ParagraphContent};
use crate::docx_parse::relationships::parse_relationships;
use crate::docx_parse::settings::parse_settings;
use crate::docx_parse::shape::{DrawingSceneNode, Shape};
use crate::docx_parse::smart_art::create_smart_art_context;
use crate::docx_parse::styles::{StyleMap, parse_style_definitions};
use crate::docx_parse::theme::{apply_theme_font_lang, parse_theme};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, parse_xml};

