// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use serde_json::Value;

use crate::docx_parse::paragraph_identity::{paragraph_occurrences, tags};

use super::paragraph_ids::S13TablePatch;
use super::s13::element_span;
