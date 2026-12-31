// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::Arc;

use exav_render_ooxml::ooxml_opc::PackageBytes;
use exav_render_ooxml::shim::yrs::{StickyIndex, Subscription};

use crate::docx_edit::compare::{CompareApplied, CompareLimits};
use crate::docx_edit::{EngineSession, UndoSession};

pub use self::error::{EngineError, EngineErrorKind, EngineResult};
pub use self::host::Host;

pub(crate) mod args;
mod controls;
mod crdt;
mod display;
mod error;
mod exports;
mod fonts;
mod frames;
pub mod free;
mod history;
mod host;
mod identity;
mod input;
mod json;
mod layout;
mod metadata;
mod open;
mod raw;
mod reads;
mod review;
mod selection;
mod tables;
mod text;

pub struct ParagraphIdentitiesCache {
    pub(crate) version: crate::docx_edit::DocumentVersion,
    pub(crate) source: Option<Arc<crate::docx_edit::identity::SourceIndex>>,
    pub(crate) json: String,
}

pub struct UpdateEventObserver {
    pub(crate) pending: Rc<RefCell<VecDeque<Vec<u8>>>>,
    pub(crate) _subscription: Subscription,
}

/// Per-peer selection state. These sticky positions are deliberately held
/// outside the yrs document: an awareness transport may publish them, but they
/// are never serialized as document content or included in save updates.
#[derive(Clone)]
pub struct LocalSelection {
    pub(crate) story: String,
    pub(crate) anchor: StickyIndex,
    pub(crate) head: StickyIndex,
}

/// One endpoint of a local table selection. The cell story is the stable
/// identity; row/column are a fallback if that cell is removed locally.
pub struct LocalCellPoint {
    pub(crate) cell_story: String,
    pub(crate) row: u32,
    pub(crate) column: u32,
}

/// Per-peer cell selection, held outside the yrs document. The sticky table
/// position survives unrelated edits in the parent story; cell-story identity
/// lets each endpoint follow inserted/deleted rows and columns.
pub struct LocalCellSelection {
    pub(crate) parent_story: String,
    pub(crate) table: StickyIndex,
    pub(crate) anchor: LocalCellPoint,
    pub(crate) head: LocalCellPoint,
}

pub(crate) struct SessionEngine {
    inner: Option<Box<EngineSession>>,
    depth: Cell<usize>,
}

impl std::ops::Deref for SessionEngine {
    type Target = EngineSession;

    fn deref(&self) -> &EngineSession {
        self.inner.as_deref().unwrap()
    }
}

impl Drop for SessionEngine {
    fn drop(&mut self) {
        let engine = self.inner.take();
        crate::docx_parse::nesting::with_nesting_stack(self.depth.get(), || drop(engine));
    }
}

pub struct EditSessionCore {
    host: Host,
    pub(crate) engine: SessionEngine,
    pub(crate) paragraph_identities_cache: RefCell<Option<ParagraphIdentitiesCache>>,
    /// This session's measurement fonts; see the module docs.
    pub(crate) fonts: crate::docx_layout::MeasureFonts,
    pub(crate) docx_source: RefCell<Option<PackageBytes>>,
    paragraph_styles: RefCell<Option<crate::docx_edit::seed::StyleResolver>>,
    parse_limits: RefCell<crate::docx_parse::ParseLimits>,
    /// The [`crate::seed::package_digest`] of `docx_source`, when known.
    pub(crate) docx_digest: RefCell<Option<String>>,
    awaiting_comment_baseline: Cell<bool>,
    update_event_observer: Option<UpdateEventObserver>,
    pub(crate) undo: UndoSession,
    pub(crate) selection: RefCell<Option<LocalSelection>>,
    cell_selection: RefCell<Option<LocalCellSelection>>,
    last_apply_profile_json: RefCell<String>,
    resident_deleted_units: Cell<u32>,
    /// The story and resulting doc epoch of the last resident text edit, until a relayout takes it.
    pub(crate) resident_text_edit: RefCell<Option<(String, u64)>>,
    /// The comparison applied here, awaiting its saved bytes.
    compared: RefCell<Option<(Box<CompareApplied>, CompareLimits)>>,
    /// Seed images as `media:{n}` tokens rather than `data:` URLs.
    media_tokens: Cell<bool>,
    /// The last content-control targets answer, while it still holds.
    pub(crate) control_targets: RefCell<Option<controls::ControlTargets>>,
}

impl Drop for EditSessionCore {
    fn drop(&mut self) {
        let undo = std::mem::take(&mut self.undo);
        let compared = self.compared.get_mut().take();
        self.on_stack(|| drop((undo, compared)));
    }
}

impl EditSessionCore {
    fn on_stack<R>(&self, f: impl FnOnce() -> R) -> R {
        crate::docx_parse::nesting::with_nesting_stack(self.engine.depth.get(), f)
    }

}
