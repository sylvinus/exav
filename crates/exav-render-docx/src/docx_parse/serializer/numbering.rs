// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S10 `numbering.xml` serializer.

use crate::docx_parse::formatting::ParagraphFormatting;
use crate::docx_parse::numbering::{AbstractNumbering, ListLevel, NumberingDefinitions, NumberingInstance};

use super::xml_writer::{XmlWriter};

