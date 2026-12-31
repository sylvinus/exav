// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Binary `FrameDelta` v1 encoder for the resident display list.
//!
//! The wire format is deliberately independent of wasm-bindgen and JSON. A
//! fixed header and fixed-size page-operation table point at aligned primitive
//! id arrays and a compact, typed value stream. Containers carry both element
//! counts and byte lengths; the browser decoder rejects any mismatch before a
//! page reaches canvas replay.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use crate::docx_layout::display_list::{DisplayList, DisplayPage, DocAttrs, Primitive};
mod typed_page;
#[derive(Clone, Debug, PartialEq)]
pub struct FramePageSnapshot {
    pub page_id: u64,
    pub anchor: String,
    pub fingerprint: u64,
    pub visual_fingerprint: u64,
    pub page_index: u32,
    /// Shared with the next frame's snapshot when the page's primitive
    /// identity is unchanged — cloning a snapshot never copies the id array.
    pub primitive_ids: Rc<[u64]>,
    pub positions: Vec<PrimitivePositionSnapshot>,
    /// Every note region note's anchor, in area then note order.
    pub note_anchors: Vec<NoteAnchorSnapshot>,
    placeholder: Option<Rc<DisplayPage>>,
    placeholder_hash: u64,
    position_span: Option<[i64; 2]>,
    position_base: i64,
    body_primitives: u32,
}

impl FramePageSnapshot {
}

/// One note region note's backlink anchor, addressed by area and note index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NoteAnchorSnapshot {
    pub area: u32,
    pub note: u32,
    pub start: Option<i64>,
    pub end: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrimitivePositionSnapshot {
    pub doc_start: Option<i64>,
    pub doc_end: Option<i64>,
    pub fragment_doc_start: Option<i64>,
    pub fragment_doc_end: Option<i64>,
    pub inline_widget_pos: Option<i64>,
}

