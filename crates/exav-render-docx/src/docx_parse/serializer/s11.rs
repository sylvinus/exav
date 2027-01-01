// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S11 content-serializer wire.

use serde::{Deserialize, Serialize};

use crate::docx_parse::block::{BlockContent, BlockSdt, StoryParser};
use crate::docx_parse::chart::ChartPartsMap;
use crate::docx_parse::image::Image;
use crate::docx_parse::inline::{InlineNode, InlineSdt, Run};
use crate::docx_parse::media::MediaMap;
use crate::docx_parse::paragraph::{DrawingContext, HexIdAllocator, Paragraph, ParagraphContent};
use crate::docx_parse::shape::Shape;
use crate::docx_parse::smart_art::SmartArtContext;
use crate::docx_parse::table::Table;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

use super::raw::CONTENT_FRAGMENT_PREFIX;
use super::s10::{SerializerDeterminism};
