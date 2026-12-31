// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
mod drawing;
pub mod language;
mod lower;
mod properties;
mod text;
mod verify;

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::OnceLock;

use serde_json::Value;

use crate::docx_parse::paragraph_identity::tags;
use crate::docx_parse::paragraph_patch::{AttrDeltaV1, Attrs, ParagraphPatchV1, PatchErrorCode, SlotV1, UnitV1};

