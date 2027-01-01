// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Undo is left out: nothing is edited.

use exav_render_ooxml::shim::yrs::Doc;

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

    pub(crate) fn diagnostics(&self) -> (usize, usize) {
        (0, 0)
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

}

impl crate::pptx_edit::DeckSession {
}
