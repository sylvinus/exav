// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Block-story dispatch and validated block SDT replay.

use crate::docx_parse::block::{BlockContent, BlockSdt};
use crate::docx_parse::xml::ParseError;

use super::xml_writer::XmlWriter;

