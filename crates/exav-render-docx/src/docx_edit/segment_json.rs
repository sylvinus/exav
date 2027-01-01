// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![cfg_attr(not(any()), allow(dead_code))]

use std::collections::BTreeMap;

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};
use exav_render_ooxml::shim::yrs::Any;

use crate::docx_edit::{SegmentContent, StorySegment};

