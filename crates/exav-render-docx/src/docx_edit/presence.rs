// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::sync::{Arc, Mutex};

use exav_render_ooxml::shim::yrs::types::{DeepObservable, Delta, Event, PathSegment};
use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::updates::encoder::Encode;
use exav_render_ooxml::shim::yrs::{Any, Assoc, GetString, ID, Out, ReadTxn, StickyIndex, Transact};

use crate::docx_edit::EditingDoc;
use crate::docx_edit::sticky_positions::sticky_index;

