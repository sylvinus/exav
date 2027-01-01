// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::docx_parse::paragraph_identity::W14_NAMESPACE as W14;
use crate::docx_parse::paragraph_patch::{AttrDeltaV1, Attrs, PatchErrorCode, SlotV1};
use crate::docx_parse::serializer::xml_writer::{XmlWriter};

