// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Comment reference embeds follow their comment's anchors.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::types::{Attrs, EntryChange, Event, PathSegment};
use exav_render_ooxml::shim::yrs::{
    Any, DeepObservable, Map, MapPrelim, MapRef, Out, ReadTxn, Subscription, Text, TextRef,
    Transact, TransactionMut,
};

use crate::docx_edit::sticky_positions::sticky_offset;
use crate::docx_edit::{COMMENTS, EditingDoc, STORIES, decode_anchor, map_string, out_len};

