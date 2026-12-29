// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::BTreeMap;

use crate::docx_parse::{S9ParseOptions};
use exav_office_base::ooxml_opc::{MAX_TOTAL_UNCOMPRESSED_BYTES, unzip_parts_where};

use super::{body_from_wire};
use crate::docx::{Document, Result};

impl Document {
}
