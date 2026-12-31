// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Typed facade for opening, editing, laying out, and saving DOCX files.

/// The font pack decoder shared by every engine.
pub use exav_render_ooxml::fonts as fonts;
pub use exav_render_ooxml::fonts::{FontNeed, FontPolicy, SubstitutionReason};
#[cfg(not(any()))]
pub use open_options::OpenOptions;

mod document;
mod error;
#[path = "../docx_view.rs"]
pub(crate) mod view;
#[path = "../docx_pages.rs"]
pub(crate) mod pages;
#[cfg(any(any(), all(), any()))]
pub(crate) mod font;
#[cfg(all())]
mod render;
#[cfg(any(all(), any()))]
mod render_layout;
pub(crate) mod requirements;
mod types;

pub use document::{Document};
#[cfg(all())]
pub use crate::docx_raster::{ImageScope, NoteKind, RenderedPage};
pub use error::Error;
#[cfg(all())]
pub use render::{MAX_PIXMAP_DIM, MAX_PIXMAP_PIXELS, RenderOptions};
pub use types::{DocumentModel};

pub use crate::docx_edit::compare::{ChangeKind, CompareDiagnostic, CompareDiagnosticCode, CompareInput, CompareLimits, CompareLocation, CompareTextSpan, ComparedChange, UnsupportedPolicy};
pub use crate::docx_edit::content_controls;
pub use crate::docx_edit::content_controls::{ContentControl, ContentControlSelector};
pub use crate::docx_edit::save::session::{SessionSaveError, Unsupported};
pub use crate::docx_edit::structured::{StorySelection};
pub use crate::docx_edit::{DocumentVersion, EditCtx, EditError, EditFailureCode, EditOperation, EditOrigin, EditingDoc, FormatPolicy, Loc, LocRange, OpError, ParagraphInput, ParagraphTarget, Receipt, SearchScope, StoryRange, SuggestCtx, TargetEdge, TextPosition, TextRange, TextRun, TextTarget};
pub use crate::docx_layout::display_list::{DisplayList, DisplayPage, HfParts, Primitive};
pub use crate::docx_layout::types::{Input as LayoutInput, Layout, LayoutOptions, MeasuredBlock, Page};
pub use crate::docx_parse::xml::ParseLimits;
pub use crate::docx_parse::{BlockContent, DirectionKind, DirectionScope, DocumentBody, HeaderFooter, InlineNode, Paragraph, ParagraphContent, Run, RunContent, Section, SectionProperties, Table, TableCell, TableRow, get_paragraph_text};

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(not(any()))]
mod open_options;
