// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap};

use serde_json::{Value, json};
use exav_render_ooxml::shim::yrs::{Any, Transact};

use super::{EngineError, EngineResult};
use crate::docx_edit::segments::SegKind;
use crate::docx_edit::{EditCtx, EditingDoc, RawOp, StoryRange};

pub(crate) fn json_to_any(value: &Value) -> EngineResult<Any> {
    Any::from_json(&value.to_string()).map_err(EngineError::message)
}

