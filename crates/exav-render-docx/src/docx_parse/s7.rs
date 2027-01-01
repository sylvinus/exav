// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! S7 body projection with complete recursively typed table content.

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::docx_parse::canonical::{canonical_sha256, from_serializable, to_canonical_bytes};
use crate::docx_parse::xml::ParseError;

