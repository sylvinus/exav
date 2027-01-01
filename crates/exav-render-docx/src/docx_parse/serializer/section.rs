// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! `w:sectPr` serializer with stable schema ordering.

use crate::docx_parse::notes::NoteProperties;
use crate::docx_parse::section::{DocumentGrid, PageBorders, SectionProperties, StoryReference};

use super::xml_writer::{XmlWriter, js_number};

