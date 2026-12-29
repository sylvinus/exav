// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Undo is left out: nothing is edited.

use exav_office_base::shim::yrs::Doc;

use crate::pptx_edit::EditResult;

#[derive(Default, serde::Serialize)]
pub struct HistoryReceipt;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UndoCaptureMode {
    Auto,
    Manual,
}

pub struct DeckUndoManager;

impl DeckUndoManager {
    pub(crate) fn new(_: &Doc, _: u64) -> EditResult<Self> {
        Ok(Self)
    }

    pub(crate) fn tracked_tables(&self) -> std::iter::Empty<&String> {
        std::iter::empty()
    }

    pub(crate) fn drop_table(&mut self, _: &Doc, _: &str) -> EditResult<()> {
        Ok(())
    }

    pub(crate) fn track_table<A, B>(&mut self, _: A, _: B) {}

    pub(crate) fn adopt_tables<A>(&mut self, _: A) {}

    pub(crate) fn assert_replay_capture(&self) -> EditResult<()> {
        Ok(())
    }

    pub(crate) fn diagnostics(&self) -> (usize, usize) {
        (0, 0)
    }

    pub(crate) fn ever_kept(&self) -> bool {
        false
    }

    pub(crate) fn undo(&mut self) -> bool {
        false
    }

    pub(crate) fn redo(&mut self) -> bool {
        false
    }

    pub(crate) fn clear(&mut self) {}

    pub(crate) fn can_undo(&self) -> bool {
        false
    }

    pub(crate) fn can_redo(&self) -> bool {
        false
    }

    pub(crate) fn capture_mode(&self) -> UndoCaptureMode {
        UndoCaptureMode::Auto
    }

    pub(crate) fn set_capture_mode(&mut self, _: UndoCaptureMode) {}

    pub(crate) fn add_undo_barrier(&mut self) {}
}

impl crate::pptx_edit::DeckSession {
    pub fn history_step(&self, _redo: bool) -> EditResult<HistoryReceipt> {
        Ok(HistoryReceipt)
    }

    pub(crate) fn with_undo_capture<T>(
        &self,
        operation: impl FnOnce() -> EditResult<T>,
    ) -> EditResult<T> {
        operation()
    }

    pub(crate) fn enable_history_receipts(&self) -> EditResult<()> {
        Ok(())
    }
}
