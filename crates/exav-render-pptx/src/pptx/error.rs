// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::fmt;

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    #[cfg(any())]
    FontSource(exav_render_ooxml::fonts::FontError),
    Parse(crate::pptx_parse::PptxError),
    Edit(crate::pptx_edit::EditError),
    Proposal(crate::pptx_edit::ProposalError),
    Render(crate::pptx_render::RenderError),
    /// A headless export read unusable bytes or refused its options.
    Export(crate::pptx_edit::structured::ExportError),
    /// The raster backend refused a surface or could not paint a primitive.
    Raster(String),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(any())]
            Self::FontSource(error) => error.fmt(formatter),
            Self::Parse(error) => error.fmt(formatter),
            Self::Edit(error) => error.fmt(formatter),
            Self::Proposal(error) => error.fmt(formatter),
            Self::Render(error) => error.fmt(formatter),
            Self::Export(error) => error.fmt(formatter),
            Self::Raster(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(any())]
            Self::FontSource(error) => Some(error),
            Self::Parse(error) => Some(error),
            Self::Edit(error) => Some(error),
            Self::Proposal(error) => Some(error),
            Self::Render(error) => Some(error),
            Self::Export(error) => Some(error),
            Self::Raster(_) => None,
        }
    }
}

impl From<crate::pptx_parse::PptxError> for Error {
    fn from(error: crate::pptx_parse::PptxError) -> Self {
        Self::Parse(error)
    }
}

impl From<crate::pptx_edit::EditError> for Error {
    fn from(error: crate::pptx_edit::EditError) -> Self {
        Self::Edit(error)
    }
}

impl From<crate::pptx_edit::ProposalError> for Error {
    fn from(error: crate::pptx_edit::ProposalError) -> Self {
        Self::Proposal(error)
    }
}

impl From<crate::pptx_render::RenderError> for Error {
    fn from(error: crate::pptx_render::RenderError) -> Self {
        Self::Render(error)
    }
}

impl From<crate::pptx_edit::structured::ExportError> for Error {
    fn from(error: crate::pptx_edit::structured::ExportError) -> Self {
        Self::Export(error)
    }
}

impl From<crate::pptx_edit::structured::ExportFailure> for Error {
    fn from(failure: crate::pptx_edit::structured::ExportFailure) -> Self {
        Self::Export(crate::pptx_edit::structured::ExportError::Refused(failure))
    }
}

