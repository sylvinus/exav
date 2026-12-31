// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use serde_json::Value;

use crate::docx_parse::paragraph_patch::{ParagraphPatchV1, PatchErrorCode, UnitV1};
use crate::docx_parse::xml::{ParseBudget, ParseLimits, parse_xml};

