// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Safe, deterministic XML serialization primitives and DOCX writer families.

mod code_spans;
pub(crate) mod comment_references;
mod comment_splice;
pub mod context;
mod field_spans;
pub mod foundation;
pub mod numbering;
pub mod paragraph;
pub mod paragraph_ids;
pub(crate) mod paragraph_patch;
pub mod parts;
mod permissions;
pub(crate) mod raw;
pub mod run;
pub mod s10;
pub mod s11;
pub mod s12;
pub mod s13;
pub mod sdt;
pub mod section;
mod section_patch;
mod smart_art;
pub use section_patch::{SectionEdit, SectionEdits};
pub(crate) mod splice;
pub mod table;
mod table_splice;
mod text_box;
pub mod watermark;
pub mod xml_writer;

pub use paragraph_ids::{S13ParagraphId, S13ParagraphIds, S13PatchedPart, S13SpliceAnchor, S13SplicedPart, S13TablePatch};
pub use s10::{SerializerDeterminism};
pub use s13::{S13SaveOptions, S13SaveRequest, S13SelectiveSave, S13SourceParagraph, S13SourceParagraphs, element_span};
pub use xml_writer::{XmlWriter, js_number};
