// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S4 drawing and media projection.

use std::collections::HashSet;
use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::chart::{Chart, DrawingChart, parse_chart_from_drawing, parse_chart_parts};
use crate::docx_parse::image::parse_drawing;
use crate::docx_parse::media::{MediaFile};
use crate::docx_parse::relationships::{RelationshipMap, parse_relationships};
use crate::docx_parse::shape::{is_shape_drawing, parse_shape_from_drawing, resolve_shape_fill_pictures};
use crate::docx_parse::smart_art::{SmartArtContext, create_smart_art_context, is_smart_art_drawing, parse_smart_art_from_drawing};
use crate::docx_parse::vml::{Watermark, extract_watermark, vml_image_content};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

