// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeSet, HashMap, HashSet};

use crate::docx_parse::block::{BlockContent, is_bookmark_block, story_block_elements, table_part_elements};
use crate::docx_parse::inline::{ComplexField, InlineNode, RunContent, parse_run};
use crate::docx_parse::notes::{Note, parse_note_type};
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent, TrackedInline, parse_tracked_change_info};
use crate::docx_parse::paragraph_identity::parse_paragraph_id;
use crate::docx_parse::paragraph_patch::{DonorV1, ParagraphPatchV1};
use crate::docx_parse::table::Table;
use crate::docx_parse::xml::{ParseBudget, ParseLimits, XmlElement, parse_xml};

use super::paragraph_ids::S13SplicedPart;

