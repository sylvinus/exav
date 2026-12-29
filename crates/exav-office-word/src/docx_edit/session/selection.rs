// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use serde_json::json;
use exav_office_base::shim::yrs::Assoc;

use super::{EditSessionCore, EngineError, EngineResult, LocalCellPoint, LocalCellSelection, LocalSelection};
use crate::docx_edit::presence::{encode_sticky, resolve_sticky_selection};
use crate::docx_edit::{EditTextView, Loc, LocRange, StoryRange};

impl EditSessionCore {
}
