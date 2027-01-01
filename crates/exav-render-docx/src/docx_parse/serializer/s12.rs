// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S12 whole-part serializer wire.

use serde::{Deserialize, Serialize};

use crate::docx_parse::block::StoryParser;
use crate::docx_parse::chart::ChartPartsMap;
use crate::docx_parse::comments::{Comment, parse_comments};
use crate::docx_parse::document::{DocumentBody};
use crate::docx_parse::header_footer::{HeaderFooter, parse_header_footer};
use crate::docx_parse::media::MediaMap;
use crate::docx_parse::notes::{Note, parse_notes};
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::smart_art::SmartArtContext;
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

use super::s10::{SerializerDeterminism};

