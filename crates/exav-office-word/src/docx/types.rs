// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use crate::docx_layout::display_list::DisplayList;
use crate::docx_layout::types::Layout;
use crate::docx_parse::chart::Chart;
use crate::docx_parse::document::DocumentBody;
use crate::docx_parse::fonts::FontTable;
use crate::docx_parse::header_footer::HeaderFooter;
use crate::docx_parse::media::MediaFile;
use crate::docx_parse::notes::Note;
use crate::docx_parse::numbering::NumberingDefinitions;
use crate::docx_parse::relationships::Relationship;
use crate::docx_parse::settings::DocumentSettings;
use crate::docx_parse::styles::StyleDefinitions;
use crate::docx_parse::theme::Theme;

pub const DEFAULT_SERIALIZATION_TIME: &str = "1970-01-01T00:00:00.000Z";

#[derive(Clone, Debug, PartialEq)]
pub struct DocumentModel {
    pub body: DocumentBody,
    pub styles: Option<StyleDefinitions>,
    pub theme: Theme,
    pub numbering: NumberingDefinitions,
    pub settings: DocumentSettings,
    pub font_table: FontTable,
    pub headers: Vec<(String, HeaderFooter)>,
    pub footers: Vec<(String, HeaderFooter)>,
    pub footnotes: Vec<Note>,
    pub endnotes: Vec<Note>,
    pub footnote_separators: Vec<Note>,
    pub endnote_separators: Vec<Note>,
    pub relationships: Vec<(String, Relationship)>,
    pub media: Vec<(String, MediaFile)>,
    pub charts: Vec<(String, Chart)>,
    pub template_variables: Vec<String>,
    pub warnings: Vec<String>,
}

