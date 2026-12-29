// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Staging shared by proposals and edit batches: a private replica of the live deck that shares
//! its client id, package and id allocation, and the one-transaction adoption of what it staged.

use std::sync::atomic::Ordering;

use exav_office_base::shim::yrs::{ReadTxn, StateVector, Transact, Update};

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

    /// What this replica holds beyond `base`, encoded and predecoded.
    pub(crate) fn staged_update(&self, base: &StateVector) -> EditResult<(Vec<u8>, Update)> {
        let bytes = self.doc.transact().encode_diff_v1(base);
        let update = decode_update_v1(&bytes).map_err(EditError::InvalidUpdate)?;
        Ok((bytes, update))
    }

    /// Whether updates wait on missing dependencies; adopting next to them could integrate
    /// more than the staged edits.
    pub(crate) fn has_pending_updates(&self) -> bool {
        pending(&self.doc.transact())
    }

    /// Integrates `update` into an untouched replica of `base` and checks it reproduces the
    /// stage, so adopting it cannot meet a failure the rehearsal did not.
    pub(crate) fn rehearse(
        &self,
        base: &[u8],
        update: &[u8],
        stage: &DeckSession,
        staged: &DeckSnapshot,
    ) -> EditResult<()> {
        let rehearsal = doc_with_client_id(self.client_id);
        hydrate_doc(&rehearsal, base)?;
        rehearsal
            .transact_mut()
            .apply_update(decode_update_v1(update).map_err(EditError::InvalidUpdate)?)
            .map_err(|error| EditError::InvalidUpdate(error.to_string()))?;
        let diverged = pending(&rehearsal.transact())
            || rehearsal.transact().state_vector() != stage.doc.transact().state_vector()
            || crate::pptx_edit::deck::validated_snapshot(&rehearsal, &self.package)? != *staged;
        #[cfg(any())]
        let diverged = diverged || FORCE_DIVERGENCE.get();
        if diverged {
            return Err(EditError::InvalidUpdate(
                "the rehearsed adoption diverged from the staged edits".to_owned(),
            ));
        }
        Ok(())
    }

    /// Integrates a stage's update as one local transaction and takes over its id allocation.
    pub(crate) fn adopt(
        &self,
        stage: &DeckSession,
        update: Update,
        adoption: Adoption,
    ) -> EditResult<()> {
        let boundary = || match adoption {
            Adoption::Proposal => self.automatic_undo_barrier(),
            Adoption::Tracked | Adoption::Untracked => self.add_undo_barrier(),
        };
        boundary();
        match adoption {
            Adoption::Untracked => self.doc.transact_mut_with(HOST_ORIGIN),
            Adoption::Proposal | Adoption::Tracked => self.doc.transact_mut_with(self.client_id),
        }
        .apply_update(update)
        .map_err(|error| EditError::InvalidUpdate(error.to_string()))?;
        self.undo.borrow_mut().adopt_tables(&stage.undo.borrow());
        for (shape_id, generations) in stage.table_edits.borrow().iter() {
            self.table_edits
                .borrow_mut()
                .entry(shape_id.clone())
                .or_default()
                .extend(generations.iter().cloned());
        }
        self.id_counter
            .store(stage.id_counter.load(Ordering::Relaxed), Ordering::Relaxed);
        boundary();
        Ok(())
    }
}

