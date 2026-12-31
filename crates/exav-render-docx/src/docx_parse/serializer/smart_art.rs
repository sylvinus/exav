// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde_json::Value;

use crate::docx_parse::image::{ImagePosition, ImageWrap, PositionAxis};
use crate::docx_parse::shape::Shape;
use crate::docx_parse::smart_art::{apply_frame_metadata, frame_model, other_model_sha256};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, XmlNode, parse_xml};

