// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! The one walker behind every structured export. It reads committed editing-stream state
//! through the batch projections and the retained source context, classifies headings and lists,
//! projects revisions, records diagnostics and admits root blocks one at a time within the budget.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use serde_json::Value;
use exav_render_ooxml::shim::yrs::{Any, Map, MapRef, Out, ReadTxn, Transact};

use super::source::{COMMENTS_PART, ENDNOTES_PART, FOOTNOTES_PART, InlineSource, Provenance, ReadSource, RelationshipTarget, SourceComment, SourceMerge, TableLayout, Witness, cell_table, move_key, story_root};
use super::*;
use crate::docx_edit::list_definitions::effective_list_state;
use crate::docx_edit::list_marker::ListState;
use crate::docx_edit::ops::{Chunk, ChunkKind};
use crate::docx_edit::queries::revision_parts;
use crate::docx_edit::read_types::{block_control_id, control_metadata, inline_control_id, nested_control_id, payload_str as any_str};
use crate::docx_edit::seed::{SourceMetadata, numeric_field_instruction};
use crate::docx_edit::sticky_positions::sticky_offset;
use crate::docx_edit::target::{EditTextView, StoryView, TextPosition, drawing_from_payload};
use crate::docx_edit::{COMMENTS, DEL, EditingDoc, INS, KIND_KEY, TextRange, decode_anchor, map_string, story_ref, story_text};

