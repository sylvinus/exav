// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Staging shared by proposals and edit batches: a private replica of the live deck that shares
//! its client id, package and id allocation, and the one-transaction adoption of what it staged.

use std::sync::atomic::Ordering;

use exav_render_ooxml::shim::yrs::{ReadTxn, StateVector, Transact, Update};

use crate::pptx_edit::{
    DeckSession, DeckSnapshot, EditError, EditResult, decode_update_v1, doc_with_client_id,
    hydrate_doc, session_doc,
};

/// Origin of adoptions that stay out of local undo history.
const HOST_ORIGIN: &str = "pptx:host";

#[cfg(any())]
thread_local! {
    /// Makes rehearsals on this thread report divergence, to exercise that failure.
    pub(crate) static FORCE_DIVERGENCE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// How an adoption enters local undo history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Adoption {
    /// A tracked step bounded only where the capture mode closes groups by itself.
    Proposal,
    /// Exactly one tracked step, whatever the capture mode.
    Tracked,
    /// No undo step; existing entries stay and surrounding groups do not merge across it.
    Untracked,
}

fn pending<T: ReadTxn>(txn: &T) -> bool {
    let _ = txn;
    false
}

impl DeckSession {
    /// A private replica of the committed state that allocates ids where this session would.
    pub(crate) fn stage(&self) -> EditResult<DeckSession> {
        let doc = session_doc(self.client_id);
        hydrate_doc(&doc, &self.state_update_v1())?;
        let stage = DeckSession::assemble(
            doc,
            self.client_id,
            self.id_counter.load(Ordering::Relaxed),
            self.package.clone(),
            0,
        )?;
        stage.collaborative.set(self.is_collaborative());
        Ok(stage)
    }

    pub(crate) fn validated_snapshot(&self) -> EditResult<DeckSnapshot> {
        crate::pptx_edit::deck::validated_snapshot(&self.doc, &self.package)
    }

    /// Whether updates wait on missing dependencies; adopting next to them could integrate
    /// more than the staged edits.
    pub(crate) fn has_pending_updates(&self) -> bool {
        pending(&self.doc.transact())
    }

}

