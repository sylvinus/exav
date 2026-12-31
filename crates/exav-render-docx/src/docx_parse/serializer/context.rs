// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Deterministic recursive serializer state.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::docx_parse::inline::DirectionScope;
use crate::docx_parse::paragraph::HexIdAllocator;
use crate::docx_parse::paragraph_identity::{allocate_paragraph_id, format_paragraph_id};
use crate::docx_parse::xml::ParseError;

use super::s10::SerializerDeterminism;
