// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use crate::docx_parse::StructuredFieldContent;
use crate::docx_parse::paragraph_patch::{AttrDeltaV1, Attrs, DonorV1, InheritanceStateV1, InheritanceV1, InsertedTextV1, LegacyParagraphV1, ParagraphPatchV1, PatchErrorCode, RunEditV1, SeedV1, SlotV1, TextEditV1, UnitV1, canonical_json_v1};
use serde_json::{Value, json};
use exav_render_ooxml::shim::yrs::Any;

use crate::docx_edit::{SegmentContent, StorySegment};

