// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use serde_json::json;

use crate::docx_parse::paragraph_identity::{W14_NAMESPACE, tags};
use crate::docx_parse::paragraph_patch::{Attrs, PatchErrorCode, UnitV1};

