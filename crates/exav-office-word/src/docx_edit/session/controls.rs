// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use serde_json::Value;
use exav_office_base::shim::yrs::{Any, Assoc, Transact};

use super::{EditSessionCore, EngineError, EngineResult};
use crate::docx_edit::presence::encode_sticky;
use crate::docx_edit::{EditCtx, Position};

impl EditSessionCore {
}

/// A [`EditSessionCore::content_control_targets_json`] answer and what it read:
/// it holds while the story structure and source are unchanged and no story
/// its controls read was stamped since `revision`.
pub(crate) struct ControlTargets {
    revision: u64,
    structure: u64,
    source: Option<std::sync::Arc<crate::docx_edit::seed::SourceMetadata>>,
    reads: std::collections::HashSet<String>,
    json: String,
}

