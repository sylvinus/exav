// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Typed native facade for opening, editing, rendering, and saving PPTX files.

/// The font pack decoder shared by every engine.
pub use exav_render_ooxml::fonts as fonts;
pub use fonts::{FontNeed, FontPolicy, SubstitutionReason};
#[cfg(not(any()))]
pub use open_options::OpenOptions;

mod error;
#[path = "../pptx_view.rs"]
pub(crate) mod view;
mod presentation;
#[cfg(all())]
mod render;
mod types;

pub use error::Error;
pub use crate::pptx_edit::engine::{parse_pptx_json, parse_pptx_json_without_media};
pub use presentation::{
    Presentation, export_pptx_markdown, export_pptx_structured, font_substitutions,
    render_pptx_markdown,
};
#[cfg(all())]
pub use render::{
    Background, MAX_IMAGE_BYTES, MAX_IMAGE_PIXELS, MAX_SLIDE_DIM, MAX_SLIDE_PIXELS, PngTarget,
    RenderOptions, RenderedPng,
};
pub use types::*;

/// Largest collaboration update or state vector the engine will decode.
pub const MAX_COLLABORATION_BYTES: usize = crate::pptx_edit::MAX_UPDATE_BYTES;
/// Largest collaboration client ID the engine accepts; 0 is rejected too.
pub const MAX_COLLABORATION_CLIENT_ID: u64 = crate::pptx_edit::MAX_SAFE_CLIENT_ID;

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(not(any()))]
mod open_options;
