// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! undo/redo over committed transactions. each stack entry is the base-op list
//! that reverses one transaction; undoing replays it and captures a redo inverse.

use serde::{Deserialize, Serialize};
use crate::xlsx_model::Workbook;

use crate::xlsx_ops::apply::{OpError, apply_history_ops, apply_ops};
use crate::xlsx_ops::op::{Op, Transaction};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UndoStack {
    undo: Vec<Vec<Op>>,
    redo: Vec<Vec<Op>>,
}

impl UndoStack {
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn recovery_stacks(&self) -> (&[Vec<Op>], &[Vec<Op>]) {
        (&self.undo, &self.redo)
    }

    #[doc(hidden)]
    pub fn from_recovery_stacks(undo: Vec<Vec<Op>>, redo: Vec<Vec<Op>>) -> Self {
        Self { undo, redo }
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub fn undo_depth(&self) -> usize {
        self.undo.len()
    }

    pub fn redo_depth(&self) -> usize {
        self.redo.len()
    }

    pub fn clear(&mut self) {
        self.undo.clear();
        self.redo.clear();
    }

    /// apply a transaction's ops and record its inverse for undo; clears the
    /// redo stack.
    pub fn commit(&mut self, wb: &mut Workbook, tx: &Transaction) -> Result<(), OpError> {
        let inverse = apply_ops(wb, &tx.ops)?;
        self.record(inverse);
        Ok(())
    }

    /// record the inverse of a transaction the caller already applied to the
    /// workbook, skipping a second apply pass; clears the redo stack.
    pub fn record(&mut self, inverse: Vec<Op>) {
        if inverse.is_empty() {
            return;
        }
        self.undo.push(inverse);
        self.redo.clear();
    }

    /// the ops the next `undo` would apply, so a caller that must clear a
    /// fallible gate before the workbook changes can check them first.
    pub fn next_undo(&self) -> Option<&[Op]> {
        self.undo.last().map(Vec::as_slice)
    }

    /// the ops the next `redo` would apply.
    pub fn next_redo(&self) -> Option<&[Op]> {
        self.redo.last().map(Vec::as_slice)
    }

    /// reverse the most recent transaction, returning the ops applied.
    pub fn undo(&mut self, wb: &mut Workbook) -> Result<Option<Vec<Op>>, OpError> {
        let Some(ops) = self.undo.last().cloned() else {
            return Ok(None);
        };
        let redo_inverse = apply_history_ops(wb, &ops)?;
        self.undo.pop();
        self.redo.push(redo_inverse);
        Ok(Some(ops))
    }

    /// re-apply the most recently undone transaction.
    pub fn redo(&mut self, wb: &mut Workbook) -> Result<Option<Vec<Op>>, OpError> {
        let Some(ops) = self.redo.last().cloned() else {
            return Ok(None);
        };
        let undo_inverse = apply_history_ops(wb, &ops)?;
        self.redo.pop();
        self.undo.push(undo_inverse);
        Ok(Some(ops))
    }
}

