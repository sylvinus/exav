// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use crate::docx_edit::content_controls::{ControlRecord, Inventory, Site};
use crate::docx_edit::{EditCtx, EditingDoc, SegmentContent, StorySegment};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use exav_office_base::shim::yrs::{Any, Map, MapPrelim, ReadTxn, Text, Transact};

impl EditingDoc {
}

