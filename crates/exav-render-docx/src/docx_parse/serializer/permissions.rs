// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Permission range markers, which the model does not keep, carried from a story part's source
//! paragraphs into the paragraphs a save writes for them.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

use crate::docx_parse::paragraph_identity::{attribute, paragraph_occurrences, tags, unescaped};

use super::paragraph_ids::S13SplicedPart;
