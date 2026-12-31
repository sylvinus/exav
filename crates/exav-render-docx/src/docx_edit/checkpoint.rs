// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::BTreeMap;
use std::sync::Arc;

use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::{ReadTxn, StateVector, Transact};

use crate::docx_edit::identity::SeenIds;
use crate::docx_edit::provenance::{Provenance};
use crate::docx_edit::session_ids::SessionIds;
use crate::docx_edit::{EditError, EditResult, EditingDoc, deterministic};

/// A replica's edits since a base state, with the identity allocation and edit provenance they
/// left, to continue on another replica that holds that base. Owned, so `Send + Sync`.
pub struct SessionCheckpoint {
    client_id: u64,
    source_session: Option<(String, String)>,
    base: StateVector,
    base_digest: [u8; 32],
    update: Vec<u8>,
    ids: BTreeMap<u64, Arc<SessionIds>>,
    saved_revision_ids: Option<BTreeMap<u32, String>>,
    seen: Option<SeenIds>,
    provenance: Provenance,
}

impl EditingDoc {
}

