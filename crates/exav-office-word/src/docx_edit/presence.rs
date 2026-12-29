// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::sync::{Arc, Mutex};

use exav_office_base::shim::yrs::types::{DeepObservable, Delta, Event, PathSegment};
use exav_office_base::shim::yrs::updates::decoder::Decode;
use exav_office_base::shim::yrs::updates::encoder::Encode;
use exav_office_base::shim::yrs::{Any, Assoc, GetString, ID, Out, ReadTxn, StickyIndex, Transact};

use crate::docx_edit::EditingDoc;
use crate::docx_edit::sticky_positions::sticky_index;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TypingInference {
    pub client_id: u64,
    pub story: String,
    pub para_id: String,
    pub end_offset: u32,
}

pub(crate) fn encode_sticky(index: &StickyIndex) -> Vec<u8> {
    index.encode_v1()
}

pub(crate) fn resolve_sticky_selection(
    doc: &EditingDoc,
    story: &str,
    anchor: &[u8],
    head: &[u8],
) -> Result<(u32, u32), String> {
    let collapsed = anchor == head;
    let anchor = StickyIndex::decode_v1(anchor).map_err(|error| error.to_string())?;
    let head = if collapsed {
        anchor.clone()
    } else {
        StickyIndex::decode_v1(head).map_err(|error| error.to_string())?
    };
    doc.resolve_cached_sticky_selection(story, &anchor, &head)
}

#[derive(Clone)]
struct InsertedContent {
    id: ID,
    story: String,
    end_index: u32,
    is_text: bool,
}

fn index_loc(doc: &EditingDoc, story: &str, index: u32) -> Result<(String, u32), String> {
    doc.paragraph_index(story)
        .map_err(|error| error.to_string())?
        .para_at(index)
        .map(|para| (para.para_id.to_string(), index.saturating_sub(para.start)))
        .ok_or_else(|| format!("selection index {index} does not resolve in story {story:?}"))
}

