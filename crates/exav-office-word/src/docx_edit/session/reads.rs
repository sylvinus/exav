// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use exav_office_base::shim::yrs::{ReadTxn, Transact};

use super::args::{json_to_any};
use super::{EditSessionCore, EngineError, EngineResult};
use crate::docx_edit::{OpError, SegmentContent, TableLocator, TextTarget};

impl EditSessionCore {
}
