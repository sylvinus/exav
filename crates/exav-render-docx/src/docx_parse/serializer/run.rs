// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Run, text-formatting, image, and shape serializers.

use crate::docx_parse::block::BlockContent;
use crate::docx_parse::drawingml::{ShapeFill, ShapeOutline};
use crate::docx_parse::formatting::TextFormatting;
use crate::docx_parse::image::{Image, ImagePosition, ImageWrap};
use crate::docx_parse::inline::{Run, RunContent, RunPropertyChange};
use crate::docx_parse::scalars::{ColorValue, ShadingProperties};
use crate::docx_parse::shape::Shape;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

use super::xml_writer::{XmlWriter, js_number};

