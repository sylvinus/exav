// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Exact text differences of aligned paragraphs in UTF-16 offsets of their projected text.

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;

use exav_render_ooxml::ooxml_diff::{DiffKind, DiffLimits, LimitFallback};
use unicode_segmentation::UnicodeSegmentation;
use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::{Any, Text, Transact};

use crate::docx_edit::ops::ChunkKind;
use crate::docx_edit::target::{AtomKind, ParagraphView, TextAtom};
use crate::docx_edit::{DEL, EditingDoc, INS, story_text};

/// One maximal differing stretch: replaced original units and their revised replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Hunk {
    pub original: Range<u32>,
    pub revised: Range<u32>,
}

