// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineError {
    pub kind: EngineErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineErrorKind {
    Message,
    PeerMetadata {
        code: &'static str,
    },
    SuggestedFormattingOverContainer,
    /// A table operation or save refused over a table that lost its payload to a concurrent undo.
    TableUnavailable,
    /// A write aimed at a table cell that a live table names while its story is missing or removed.
    CellHasNoStory,
}

pub type EngineResult<T> = Result<T, EngineError>;

impl EngineError {
    /// An error carrying `error`'s text. The text of an unavailable-table refusal, a
    /// [`crate::EditError::CellHasNoStory`] or an [`crate::OpError::CellHasNoStory`] keeps its
    /// kind, so every session path that refuses such a table or cell reports it alike.
    pub fn message(error: impl fmt::Display) -> Self {
        let message = error.to_string();
        let kind = if message == crate::docx_edit::unavailable_tables::TABLE_UNAVAILABLE {
            EngineErrorKind::TableUnavailable
        } else if is_cell_has_no_story(&message) {
            EngineErrorKind::CellHasNoStory
        } else {
            EngineErrorKind::Message
        };
        Self { kind, message }
    }
}

/// Whether `message` is exactly the `table cell {id:?} has no story` text of a cell refusal.
fn is_cell_has_no_story(message: &str) -> bool {
    message
        .strip_prefix("table cell \"")
        .is_some_and(|rest| rest.ends_with("\" has no story"))
}

#[doc(hidden)]
impl From<crate::docx_parse::ParseError> for EngineError {
    fn from(error: crate::docx_parse::ParseError) -> Self {
        Self::message(error)
    }
}

impl From<crate::docx_edit::OpError> for EngineError {
    fn from(error: crate::docx_edit::OpError) -> Self {
        let kind = match &error {
            crate::docx_edit::OpError::SuggestedFormattingOverContainer => {
                EngineErrorKind::SuggestedFormattingOverContainer
            }
            crate::docx_edit::OpError::TableUnavailable => EngineErrorKind::TableUnavailable,
            crate::docx_edit::OpError::CellHasNoStory(_) => EngineErrorKind::CellHasNoStory,
            _ => EngineErrorKind::Message,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }
}

impl From<crate::docx_edit::EditError> for EngineError {
    fn from(error: crate::docx_edit::EditError) -> Self {
        let kind = match &error {
            crate::docx_edit::EditError::CellHasNoStory(_) => EngineErrorKind::CellHasNoStory,
            _ => EngineErrorKind::Message,
        };
        Self {
            kind,
            message: error.to_string(),
        }
    }
}

impl From<crate::docx_edit::PeerMetadataError> for EngineError {
    fn from(error: crate::docx_edit::PeerMetadataError) -> Self {
        let code = error.code();
        Self {
            kind: EngineErrorKind::PeerMetadata { code },
            message: error.to_string(),
        }
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}
