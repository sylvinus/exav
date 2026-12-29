// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::sync::Arc;

use serde_json::{Value};

use super::{EditSessionCore, EngineError, EngineResult, ParagraphIdentitiesCache};
use crate::docx_edit::{ParagraphRef, SpliceAnchor};

impl EditSessionCore {
    #[cfg_attr(not(any()), allow(dead_code))]
    pub(crate) fn run_inheritance_styles(&self, styles_json: &str) -> EngineResult<Value> {
        serde_json::from_str(styles_json).map_err(EngineError::message)
    }
}
