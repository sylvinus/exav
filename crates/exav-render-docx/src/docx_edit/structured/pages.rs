// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Page fragments of a structured export: the physical page, region and story occurrence that
//! shows each exported block and inline, read from the layout the export was captured with.
//!
//! Layout placement (line windows, row windows, bands and note areas) comes from
//! [`docx_layout::placement`]; the lowering map recorded with the laid-out blocks turns display
//! positions back into story units, and the batch projection turns those into the anchors the
//! export already carries. No other offset space is exposed.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use crate::docx_layout::display_list::DisplayList;
use crate::docx_layout::footnotes::{NoteContent, NoteKind as LayoutNoteKind};
use crate::docx_layout::header_footer::{HeaderFooterKind, HeaderFooterPayload, HeaderFooterType};
use crate::docx_layout::hit::{RangeRect, RangeRectIndex, note_primitives};
use crate::docx_layout::types::{Layout, LayoutBlock, MeasuredBlock, Page, ParagraphBlock};
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::sha2::{Digest, Sha256};
use exav_render_ooxml::shim::yrs::{Any, Map, Out, ReadTxn, Transact};

use super::*;
use crate::docx_edit::bridge::LoweringMap;
use crate::docx_edit::ops::ChunkKind;
use crate::docx_edit::target::{EditTextView, StoryView};
use crate::docx_edit::{DEL, INS, KIND_KEY, PPR_CHANGE, PPR_DEL, PPR_INS, TextPosition, TextRange, story_ref};

fn hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}"));
    }
    hex
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

