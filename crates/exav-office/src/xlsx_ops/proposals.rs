// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! HITL agent-proposal store: pending agent edits held out of the workbook
//! until a human accepts or rejects. display texts are captured upstream.

use serde::{Deserialize, Serialize};
use crate::xlsx_model::CellValue;

use crate::xlsx_ops::{CellState, NumberFormatMutation};

#[derive(Debug, Clone, PartialEq)]
pub struct ProposalGhost {
    pub sheet: u32,
    pub row: u32,
    pub col: u32,
    pub old_text: String,
    pub new_text: String,
    pub alignment_value: CellValue,
}

/// one cell edit inside a proposal. `input` is the raw editor string re-applied
/// on accept and stays off the wire; `old_text`/`new_text` are display texts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposedEdit {
    pub sheet: u32,
    pub row: u32,
    pub col: u32,
    #[serde(skip)]
    pub input: String,
    #[serde(skip)]
    pub old_state: CellState,
    #[serde(skip)]
    pub number_format: Option<NumberFormatMutation>,
    pub a1: String,
    pub old_text: String,
    pub new_text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale: Option<bool>,
}

/// a pending agent proposal; serializes with `edits` presented as `cells`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    pub id: String,
    pub agent_id: String,
    pub note: Option<String>,
    #[serde(rename = "cells")]
    pub edits: Vec<ProposedEdit>,
    #[serde(skip)]
    pub ghosts: Vec<ProposalGhost>,
}

/// the session's live set of pending proposals, with a monotonic id counter.
#[derive(Debug, Clone, Default)]
pub struct ProposalSet {
    next_id: u64,
    proposals: Vec<Proposal>,
}

impl ProposalSet {
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn with_id_counter(next_id: u64) -> Self {
        Self {
            next_id,
            proposals: Vec::new(),
        }
    }

    #[doc(hidden)]
    pub fn id_counter(&self) -> u64 {
        self.next_id
    }

    /// allocate the next proposal id (`p1`, `p2`, ...).
    pub fn next_id(&mut self) -> String {
        self.next_id += 1;
        format!("p{}", self.next_id)
    }

    pub fn add(&mut self, proposal: Proposal) {
        self.proposals.push(proposal);
    }

    pub fn list(&self) -> &[Proposal] {
        &self.proposals
    }

    pub fn get_mut(&mut self, id: &str) -> Option<&mut Proposal> {
        self.proposals.iter_mut().find(|proposal| proposal.id == id)
    }

    /// remove and return the proposal with `id`, if present.
    pub fn take(&mut self, id: &str) -> Option<Proposal> {
        let pos = self.proposals.iter().position(|p| p.id == id)?;
        Some(self.proposals.remove(pos))
    }

    /// drop the proposal with `id`; reports whether one was removed.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.proposals.len();
        self.proposals.retain(|p| p.id != id);
        before != self.proposals.len()
    }

    pub fn clear(&mut self) {
        self.proposals.clear();
    }
}

