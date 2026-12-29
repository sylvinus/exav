// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;
use std::sync::Arc;

use exav_office_base::ooxml_opc::PackageBytes;
use serde_json::{Value, json};

use super::{EditSessionCore, EngineError, EngineResult, UpdateEventObserver};
use crate::docx_edit::engine::RelayoutTrigger;
use crate::docx_edit::{EditingDoc};

impl EditSessionCore {
}
