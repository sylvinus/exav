// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};
use std::sync::Arc;
#[cfg(any(any(), all(), any()))]
use std::sync::Mutex;
use std::sync::atomic::AtomicU32;

use crate::docx_edit::save::session::{SessionSaveError, Unsupported};
use crate::docx_edit::{EditCtx, EditingDoc, ParagraphIdentities, ParagraphRef, ParagraphSavePlan, Receipt, SegmentContent, SessionCheckpoint, SpliceAnchor, StoryRange, StorySegment};
use crate::docx_layout::types::Input as LayoutInput;
use crate::docx_parse::block::BlockContent;
use crate::docx_parse::document::{DocumentBody, Section, get_paragraph_text};
use crate::docx_parse::inline::{InlineNode, Run, RunContent, RunType};
use crate::docx_parse::notes::Note;
use crate::docx_parse::numbering::NumberingDefinitions;
use crate::docx_parse::paragraph::{Paragraph, ParagraphContent};
use crate::docx_parse::paragraph_identity::{allocate_paragraph_id, format_paragraph_id, package_paragraph_ids};
use crate::docx_parse::relationships::Relationship;
use crate::docx_parse::s9::{S9DocumentBodyWire, S9DocumentWire, S9PackageWire, S9ParseOptions, S9SectionWire, S9WireEnvelope};
use crate::docx_parse::serializer::paragraph_ids::{S13TouchedPart, S13WholePart};
use crate::docx_parse::serializer::{S13ParagraphId, S13ParagraphIds, S13PatchedPart, S13SpliceAnchor, S13SplicedPart};
use crate::docx_parse::table::Table;
use crate::docx_parse::xml::ParseLimits;
use exav_render_ooxml::shim::sha2::{Digest, Sha256};

use crate::docx::{DocumentModel, Error, OpenOptions, Result};

mod model_save;
mod session;
mod text_box_edit;

pub struct Document {
    /// Inflated package parts retained from open for `save` to reuse.
    pub(crate) original_parts: Vec<(String, Vec<u8>)>,
    source: Vec<u8>,
    seed: String,
    model: ModelSlot,
    pub(crate) nesting_depth: usize,
    pub(crate) source_depth: usize,
    /// By body paragraph ordinal, the fresh ID handed to a paragraph that
    /// repeats an earlier paragraph's ID and the authored ID it saves with
    /// until it is edited or the model is changed.
    authored_ids: BTreeMap<usize, (String, String)>,
    opened_ids: BTreeMap<usize, (String, String)>,
    /// What a save writes when the model holds only the session edits; `None` once it cannot.
    session_baseline: Option<SavedFields>,
    source_body: Option<DocumentBody>,
    session_edits: Vec<SessionEdit>,
    /// The editing session after the last session edit, which the next one continues.
    session_checkpoint: Option<(SessionCheckpoint, Vec<u8>)>,
    /// The paragraph save plan of the session state the model holds.
    session_plan: Option<S13ParagraphIds>,
    /// The Yrs client this replica edits as when it collaborates.
    client_id: Option<u64>,
    emitted_client_clock: AtomicU32,
    version_nonce: u64,
    generation: u64,
    dirty: Dirty,
    pub(crate) parse_limits: ParseLimits,
    default_limits: bool,
    pub(crate) media: Option<crate::docx_parse::media::MediaTable>,
    #[cfg(any(any(), all(), any()))]
    pub(crate) fonts: Mutex<crate::docx::font::FontRegistry>,
    #[cfg(any())]
    pub(crate) font_manager: FontManager,
    #[cfg(all())]
    pub(crate) images: crate::docx::render::ImageRegistry,
}

struct ModelSlot(Option<DocumentModel>);

impl std::ops::Deref for ModelSlot {
    type Target = DocumentModel;

    fn deref(&self) -> &DocumentModel {
        self.0.as_ref().unwrap()
    }
}

impl std::ops::DerefMut for ModelSlot {
    fn deref_mut(&mut self) -> &mut DocumentModel {
        self.0.as_mut().unwrap()
    }
}

impl Drop for Document {
    fn drop(&mut self) {
        let (model, baseline) = (self.model.0.take(), self.session_baseline.take());
        let source_body = self.source_body.take();
        crate::docx_parse::nesting::with_nesting_stack(self.nesting_depth, || {
            drop((model, baseline, source_body))
        });
    }
}

/// What changed since open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dirty {
    Clean,
    LoggedEdits,
    /// The model holds what the editing session saves.
    Session,
    /// Set by any `model_mut` borrow.
    ModelChanged,
}

impl Document {
    pub fn open(bytes: &[u8]) -> Result<Self> {
        Self::open_with_limits(bytes, &ParseLimits::default())
    }

    /// [`Document::open`] under a caller-supplied parse budget. A document that
    /// exceeds any limit is rejected rather than truncated.
    pub fn open_with_limits(bytes: &[u8], limits: &ParseLimits) -> Result<Self> {
        Self::open_with_limits_and_options(bytes, limits, &OpenOptions::default())
    }

    fn open_with_limits_and_options(
        bytes: &[u8],
        limits: &ParseLimits,
        options: &OpenOptions,
    ) -> Result<Self> {
        #[cfg(not(any()))]
        let _ = options;
        #[cfg(any())]
        let font_manager = FontManager::new(&options.font_source, options.font_loading)?;
        let (parsed, original_parts, media, nesting_depth) =
            crate::docx_parse::s9::parse_docx_s9_wire_with_media_and_depth(
                exav_render_ooxml::ooxml_opc::PackageBytes::from(bytes),
                S9ParseOptions {
                    source_ordinals: true,
                    ..S9ParseOptions::default()
                },
                limits,
            )?;
        let mut document = Self::from_parsed(parsed, original_parts, nesting_depth, bytes, limits)?;
        document.media = Some(media);
        Ok(document)
    }

    pub(crate) fn from_parsed(
        parsed: crate::docx_parse::s9::S9WireEnvelope,
        original_parts: Vec<(String, Vec<u8>)>,
        nesting_depth: usize,
        bytes: &[u8],
        limits: &ParseLimits,
    ) -> Result<Self> {
        crate::docx_parse::nesting::with_nesting_stack(nesting_depth, || {
            let mut document = parsed.document;
            let authored_ids = address_repeated_paragraphs(
                &mut document.package.document.content,
                &original_parts,
            );
            let model = model_from_package(
                document.package,
                document.template_variables.unwrap_or_default(),
                document.warnings.unwrap_or_default(),
            );
            let document = Self {
                original_parts,
                source: bytes.to_vec(),
                seed: format!("{:x}", Sha256::digest(bytes)),
                session_baseline: Some(SavedFields::of(&model)),
                source_body: None,
                session_edits: Vec::new(),
                session_checkpoint: None,
                session_plan: None,
                client_id: None,
                emitted_client_clock: AtomicU32::new(0),
                version_nonce: 0,
                generation: 0,
                dirty: Dirty::Clean,
                parse_limits: limits.clone(),
                default_limits: *limits == ParseLimits::default(),
                media: None,
                model: ModelSlot(Some(model)),
                nesting_depth,
                source_depth: nesting_depth,
                opened_ids: authored_ids.clone(),
                authored_ids,
                #[cfg(any(any(), all(), any()))]
                fonts: Mutex::new(crate::docx::font::FontRegistry::default()),
                #[cfg(any())]
                font_manager,
                #[cfg(all())]
                images: crate::docx::render::ImageRegistry::default(),
            };
            let mut document = document;
            document.version_nonce = session::version_nonce(&document.seed);
            document.load_embedded_fonts()?;
            #[cfg(any())]
            for font in &options.fonts {
                document.register_font(&font.family, font.bold, font.italic, &font.data)?;
            }
            Ok(document)
        })
    }

    pub fn model(&self) -> &DocumentModel {
        &self.model
    }

    /// Whether the model is unchanged since an open under the default limits.
    pub(crate) fn renders_from_model(&self) -> bool {
        self.dirty == Dirty::Clean
    }

    pub(crate) fn source_bytes(&self) -> &[u8] {
        &self.source
    }

    /// The current model as the parsed package seeding reads.
    pub(crate) fn envelope(&self) -> S9WireEnvelope {
        let model = self.model.clone();
        S9WireEnvelope {
            wire_version: 1,
            document: S9DocumentWire {
                package: S9PackageWire {
                    document: S9DocumentBodyWire::from(Self::with_authored_ids(
                        model.body,
                        &self.authored_ids,
                    )),
                    styles: model.styles,
                    theme: model.theme,
                    numbering: model.numbering,
                    settings: model.settings,
                    font_table: model.font_table,
                    header_entries: Some(model.headers),
                    footer_entries: Some(model.footers),
                    footnotes: Some(model.footnotes),
                    endnotes: Some(model.endnotes),
                    footnote_separators: Some(model.footnote_separators),
                    endnote_separators: Some(model.endnote_separators),
                    relationship_entries: model.relationships,
                    media_entries: Vec::new(),
                    chart_entries: model.charts,
                },
                template_variables: None,
                warnings: (!model.warnings.is_empty()).then_some(model.warnings),
            },
            embedded_font_parts: Vec::new(),
            font_table_relationships_xml: None,
            canonical_base64: None,
            canonical_sha256: None,
        }
    }

    /// `body` as it saves: a paragraph still at its ordinal with its fresh ID
    /// keeps its authored ID.
    fn with_authored_ids(
        mut body: DocumentBody,
        authored_ids: &BTreeMap<usize, (String, String)>,
    ) -> DocumentBody {
        if !authored_ids.is_empty() {
            let mut ordinal = 0usize;
            visit_paragraphs_mut(&mut body.content, &mut |paragraph| {
                ordinal += 1;
                let Some((fresh, authored)) = authored_ids.get(&(ordinal - 1)) else {
                    return;
                };
                if paragraph.para_id.as_ref() == Some(fresh) {
                    let paragraph = Arc::make_mut(paragraph);
                    paragraph.para_id = Some(authored.clone());
                    paragraph.repeated_para_id = Some(true);
                }
            });
        }
        body
    }
}

/// The model fields a save writes.
struct SavedFields {
    body: DocumentBody,
    headers: Vec<(String, crate::docx_parse::HeaderFooter)>,
    footers: Vec<(String, crate::docx_parse::HeaderFooter)>,
    footnotes: Vec<Note>,
    endnotes: Vec<Note>,
    footnote_separators: Vec<Note>,
    endnote_separators: Vec<Note>,
    relationships: Vec<(String, Relationship)>,
    numbering: NumberingDefinitions,
}

impl SavedFields {
    fn of(model: &DocumentModel) -> Self {
        Self {
            body: model.body.clone(),
            headers: model.headers.clone(),
            footers: model.footers.clone(),
            footnotes: model.footnotes.clone(),
            endnotes: model.endnotes.clone(),
            footnote_separators: model.footnote_separators.clone(),
            endnote_separators: model.endnote_separators.clone(),
            relationships: model.relationships.clone(),
            numbering: model.numbering.clone(),
        }
    }

}

/// A text replacement the save replays into the editing session.
struct SessionEdit {
    para_id: Option<String>,
    /// The paragraph's `w:p` occurrence in the body part.
    ordinal: u32,
    text: String,
    expected: String,
    context: EditCtx,
}

impl SessionEdit {
}

/// Gives each paragraph that repeats an earlier paragraph's ID a fresh one no
/// package part uses, returning the fresh and authored IDs by paragraph ordinal.
fn address_repeated_paragraphs(
    blocks: &mut [BlockContent],
    parts: &[(String, Vec<u8>)],
) -> BTreeMap<usize, (String, String)> {
    let mut authored_ids = BTreeMap::new();
    let mut occupied = None;
    let mut next_ordinal = 0usize;
    visit_paragraphs_mut(blocks, &mut |paragraph| {
        let ordinal = next_ordinal;
        next_ordinal += 1;
        if paragraph.repeated_para_id != Some(true) {
            return;
        }
        let occupied = occupied.get_or_insert_with(|| package_paragraph_ids(parts));
        let Some(id) = allocate_paragraph_id(&format!("body#{ordinal}"), occupied) else {
            return;
        };
        occupied.insert(id);
        let paragraph = Arc::make_mut(paragraph);
        let fresh = format_paragraph_id(id);
        if let Some(authored) = paragraph.para_id.replace(fresh.clone()) {
            authored_ids.insert(ordinal, (fresh, authored));
        }
        paragraph.repeated_para_id = None;
    });
    authored_ids
}

fn visit_paragraphs_mut(blocks: &mut [BlockContent], visit: &mut impl FnMut(&mut Arc<Paragraph>)) {
    for block in blocks {
        match block {
            BlockContent::Paragraph(paragraph) => visit(paragraph),
            BlockContent::Table(table) => {
                for row in &mut Arc::make_mut(table).rows {
                    for cell in &mut row.cells {
                        visit_paragraphs_mut(&mut cell.content, visit);
                    }
                }
            }
            BlockContent::BlockSdt(sdt) => {
                visit_paragraphs_mut(&mut Arc::make_mut(sdt).content, visit)
            }
            BlockContent::RawXml(_) => {}
        }
    }
}

fn model_from_package(
    package: S9PackageWire,
    template_variables: Vec<String>,
    warnings: Vec<String>,
) -> DocumentModel {
    let S9PackageWire {
        document,
        styles,
        theme,
        numbering,
        settings,
        font_table,
        header_entries,
        footer_entries,
        footnotes,
        endnotes,
        footnote_separators,
        endnote_separators,
        relationship_entries,
        media_entries,
        chart_entries,
    } = package;
    DocumentModel {
        body: body_from_wire(document),
        styles,
        theme,
        numbering,
        settings,
        font_table,
        headers: header_entries.unwrap_or_default(),
        footers: footer_entries.unwrap_or_default(),
        footnotes: footnotes.unwrap_or_default(),
        endnotes: endnotes.unwrap_or_default(),
        footnote_separators: footnote_separators.unwrap_or_default(),
        endnote_separators: endnote_separators.unwrap_or_default(),
        relationships: relationship_entries,
        media: media_entries
            .into_iter()
            .map(|(key, file)| {
                (
                    key,
                    Arc::try_unwrap(file).unwrap_or_else(|file| (*file).clone()),
                )
            })
            .collect(),
        charts: chart_entries,
        template_variables,
        warnings,
    }
}

fn body_from_wire(wire: S9DocumentBodyWire) -> DocumentBody {
    let sections = wire.sections.map(|sections| {
        sections
            .into_iter()
            .map(|section| section_from_wire(section, &wire.content))
            .collect()
    });
    DocumentBody {
        content: wire.content,
        sections,
        final_section_properties: wire.final_section_properties,
        custom_root_bindings: wire.custom_root_bindings,
        comments: wire.comments,
    }
}

fn section_from_wire(section: S9SectionWire, content: &[BlockContent]) -> Section {
    Section {
        id: section.id,
        properties: section.properties,
        content: content
            .get(section.content_start..section.content_end)
            .unwrap_or_default()
            .to_vec(),
    }
}

