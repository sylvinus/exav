// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Filling a text content control with plain text: the text rules, the canonical content that
//! replaces an inline control's frozen content or a block control's paragraphs, and the property
//! changes that clear its placeholder state.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::Value;
use exav_render_ooxml::shim::yrs::types::Attrs;
use exav_render_ooxml::shim::yrs::{Any, Map, MapPrelim, Text};

use crate::docx_edit::format::PROTECTED_ATTRS;
use crate::docx_edit::op::{OpError, OpResult};
use crate::docx_edit::ops::utf16_len;
use crate::docx_edit::{EditCtx, EditingDoc, KIND_KEY, ParagraphId, insertion_attrs, story_ref};

impl EditingDoc {
}

