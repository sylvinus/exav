// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

use exav_render_ooxml::fonts::{FontPolicy, FontSubstitution, SubstitutionReason};

use crate::pptx_edit::structured::{
    PptxExportOptions, PptxExportResult, PptxMarkdownContent, PptxStructuredContent,
};
use crate::pptx_edit::{
    CaretAnchor, CommandReadResponse, CommentFlavor, CommentReceipt, CommentSnapshot, DeckSession,
    DeckSnapshot, DocumentVersion, EditCtx, EditError, EditOutcome, EditRefusal, EditRequest,
    FindOutcome, FindRequest, HistoryReceipt, LineDraft, PictureDraft, PresetShapeDraft,
    ReadOutcome, ReadRequest, ShapeAdjustReceipt, ShapeDraft, ShapeFill, ShapeFillReceipt,
    ShapeReceipt, ShapeRect, ShapeStroke, ShapeStrokeReceipt, ShapeZOrderReceipt,
    SlideBackgroundReceipt, SlideReceipt, SlideScope, StorySnapshot, TableColumnWidth, TableEdit,
    TableInsertPosition, TableReceipt, TextParagraphDraft, TextReceipt, TextSearchMatch, TextStyle,
    TextStylePatch, TransformReceipt, UndoCaptureMode, UpdateEvent, UpdateSubscription,
    ValidationOutcome,
};
use crate::pptx_parse::{
    MediaPart, ParseLimits, PptxPackage, Presentation as PresentationModel, Slide, SlideLayout,
    SlideMaster, ThemePart,
};
use crate::pptx_render::{RenderError, RenderedSlide, SlideRenderer};

use crate::pptx::{Error, Result};

const STANDALONE_CLIENT_ID: u64 = 1;
fn slide_scope(session: &DeckSession, slide_index: usize) -> Result<SlideScope> {
    session
        .slide_scope(slide_index)
        .map_err(|error| match error {
            EditError::OutOfBounds { .. } => RenderError::SlideNotFound(slide_index).into(),
            error => error.into(),
        })
}

pub struct Presentation {
    session: DeckSession,
    renderer: Mutex<SlideRenderer>,
    #[cfg(any())]
    font_manager: FontManager,
    embedded_fonts: HashSet<(String, bool, bool)>,
    #[cfg(any())]
    primary_font_families: HashSet<String>,
    #[cfg(any())]
    registered_fonts: Vec<RegisteredFont>,
    #[cfg(any())]
    application_fallbacks: usize,
    #[cfg(any())]
    resolved_fonts: Mutex<HashSet<FontRequestKey>>,
    #[cfg(all())]
    caches: crate::pptx::render::RenderCaches,
}

impl Presentation {
    pub fn proposals(&self) -> Result<Vec<crate::pptx::Proposal>> {
        Ok(self.session.proposals()?)
    }

    pub fn open(bytes: &[u8]) -> Result<Self> {
        Self::open_with_limits_internal(bytes, &ParseLimits::default(), STANDALONE_CLIENT_ID)
    }

    pub fn open_with_limits(bytes: &[u8], limits: &ParseLimits) -> Result<Self> {
        Self::open_with_limits_internal(bytes, limits, STANDALONE_CLIENT_ID)
    }

    fn open_with_limits_internal(
        bytes: &[u8],
        limits: &ParseLimits,
        client_id: u64,
    ) -> Result<Self> {
        let package = crate::pptx_parse::parse_pptx_with_limits(bytes, limits)?;
        let session = DeckSession::from_package_with_source(package, bytes, client_id)?;
        let presentation = Self {
            session,
            renderer: Mutex::new(SlideRenderer::new()),
            #[cfg(any())]
            font_manager: FontManager::new(
                &OpenOptions::default().font_source,
                OpenOptions::default().font_loading,
            )?,
            embedded_fonts: HashSet::new(),
            #[cfg(any())]
            primary_font_families: HashSet::new(),
            #[cfg(any())]
            registered_fonts: Vec::new(),
            #[cfg(any())]
            application_fallbacks: 0,
            #[cfg(any())]
            resolved_fonts: Mutex::new(HashSet::new()),
            #[cfg(all())]
            caches: crate::pptx::render::RenderCaches::default(),
        };
        let mut presentation = presentation;
        presentation.load_embedded_fonts()?;
        Ok(presentation)
    }

    fn load_embedded_fonts(&mut self) -> Result<()> {
        let package = self.session.package();
        let owner = &package.presentation.part_path;
        let (directory, name) = owner.rsplit_once('/').unwrap_or(("", owner));
        let relationships = format!("{directory}/_rels/{name}.rels");
        let fonts = exav_render_ooxml::fonts::embedded_font_definitions(
            owner,
            package.part_bytes(owner).unwrap_or_default(),
            package.part_bytes(&relationships).unwrap_or_default(),
            |path| package.part_bytes(path),
        );
        for font in fonts {
            match self.renderer().register_font(
                &font.family,
                font.bold,
                font.italic,
                &font.data,
            ) {
                Ok(_) => {}
                Err(RenderError::Font(_)) => continue,
                Err(error) => return Err(error.into()),
            };
            self.embedded_fonts
                .insert((font.family.trim().to_lowercase(), font.bold, font.italic));
        }
        Ok(())
    }

    pub fn client_id(&self) -> u64 {
        self.session.client_id()
    }

    pub fn is_collaborative(&self) -> bool {
        self.session.is_collaborative()
    }

    pub fn package(&self) -> &PptxPackage {
        self.session.package()
    }

    pub fn model(&self) -> &PresentationModel {
        &self.package().presentation
    }

    pub fn slides(&self) -> &[Slide] {
        &self.package().slides
    }

    pub fn layouts(&self) -> &[SlideLayout] {
        &self.package().layouts
    }

    pub fn masters(&self) -> &[SlideMaster] {
        &self.package().masters
    }

    pub fn themes(&self) -> &[ThemePart] {
        &self.package().themes
    }

    pub fn media(&self) -> &[MediaPart] {
        &self.package().media
    }

    /// Resolves a display-list image asset, including unsaved pictures.
    pub fn media_bytes(&self, asset_id: &str) -> Result<Vec<u8>> {
        Ok(self.session.media_bytes(asset_id)?)
    }

    pub fn snapshot(&self) -> Result<DeckSnapshot> {
        Ok(self.session.snapshot()?)
    }

    /// The session-scoped version token of the committed deck state; see
    /// [`DeckSession::version`].
    pub fn version(&self) -> DocumentVersion {
        self.session.version()
    }

    /// Slide ids in deck order, without serializing a full [`DeckSnapshot`].
    pub fn slide_ids(&self) -> Result<Vec<String>> {
        Ok(self.session.slide_ids()?)
    }

    pub fn story(&self, story_id: &str) -> Result<StorySnapshot> {
        Ok(self.session.story(story_id)?)
    }

    pub fn delete_text(
        &self,
        context: &EditCtx,
        story_id: &str,
        start: u32,
        end: u32,
    ) -> Result<TextReceipt> {
        Ok(self.session.delete_text(context, story_id, start, end)?)
    }

    pub fn comments(&self) -> Result<Vec<CommentSnapshot>> {
        Ok(self.session.comments()?)
    }

    pub fn comment_flavor(&self) -> Result<CommentFlavor> {
        Ok(self.session.comment_flavor()?)
    }

    pub fn register_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: &[u8],
    ) -> Result<u32> {
        if self
            .embedded_fonts
            .iter()
            .any(|(name, _, _)| *name == family.trim().to_lowercase())
        {
            return self.register_fallback_font(family, bold, italic, bytes);
        }
        let id = self.renderer().register_font(family, bold, italic, bytes)?;
        #[cfg(any())]
        {
            let family = family.trim().to_lowercase();
            let replaced: Vec<_> = self
                .registered_fonts
                .iter()
                .filter(|font| {
                    !font.embedded
                        && !font.fallback
                        && font.id != id
                        && (font.family.as_str(), font.bold, font.italic)
                            == (family.as_str(), bold, italic)
                })
                .map(|font| font.id)
                .collect();
            self.registered_fonts.retain(|font| {
                font.embedded
                    || font.fallback
                    || (font.family.as_str(), font.bold, font.italic)
                        != (family.as_str(), bold, italic)
            });
            self.registered_fonts.push(RegisteredFont {
                family: family.clone(),
                bold,
                italic,
                id,
                embedded: false,
                fallback: false,
            });
            if self.primary_font_families.insert(family.clone()) {
                self.renderer().retain_font_style(&family, bold, italic);
            }
            for id in replaced {
                if !self.registered_fonts.iter().any(|font| font.id == id) {
                    self.renderer().remove_fallback_face(id);
                    self.resolved_fonts
                        .get_mut()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clear();
                }
            }
            self.resolved_fonts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .retain(|(name, _, _, _)| name != &family);
        }
        Ok(id)
    }

    pub fn register_fallback_font(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: &[u8],
    ) -> Result<u32> {
        #[cfg(any())]
        {
            let id = self.renderer().register_priority_fallback_font(
                family,
                bold,
                italic,
                bytes,
                self.application_fallbacks,
            )?;
            self.application_fallbacks += 1;
            self.registered_fonts.push(RegisteredFont {
                family: family.trim().to_lowercase(),
                bold,
                italic,
                id,
                embedded: false,
                fallback: true,
            });
            self.resolved_fonts
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
            Ok(id)
        }
        #[cfg(not(any()))]
        {
            Ok(self
                .renderer()
                .register_fallback_font(family, bold, italic, bytes)?)
        }
    }

    /// Tests a slide point in display-list pixels, measured from the top left.
    pub fn hit_test(
        &self,
        slide_index: usize,
        x: f32,
        y: f32,
    ) -> Result<Option<crate::pptx::HitTestResult>> {
        let scope = slide_scope(&self.session, slide_index)?;
        #[cfg(any())]
        self.prepare_fonts(self.session.package(), std::slice::from_ref(&scope))?;
        Ok(self
            .renderer()
            .layout_scoped_slide(self.session.package(), &scope)?
            .hit_test(x, y))
    }

    pub(crate) fn renderer(&self) -> MutexGuard<'_, SlideRenderer> {
        self.renderer.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(all())]
    pub(crate) fn caches(&self) -> &crate::pptx::render::RenderCaches {
        &self.caches
    }

    pub(super) fn render_slide_with_renderer(
        &self,
        slide_index: usize,
        policy: FontPolicy,
    ) -> Result<(RenderedSlide, Option<SlideRenderer>)> {
        let scope = slide_scope(&self.session, slide_index)?;
        self.render_scoped_slide_with_fonts(self.package(), &scope, policy)
    }

    fn render_scoped_slide_with_fonts(
        &self,
        package: &PptxPackage,
        scope: &SlideScope,
        policy: FontPolicy,
    ) -> Result<(RenderedSlide, Option<SlideRenderer>)> {
        #[cfg(any())]
        self.prepare_fonts(package, std::slice::from_ref(scope))?;
        let rendered = {
            let renderer = self.renderer();
            renderer
                .layout_scoped_slide(package, scope)
                .map_err(Error::from)
                .and_then(|rendered| Self::with_fonts(&renderer, rendered))
        };
        match rendered {
            Err(error @ Error::Render(RenderError::NoFont)) if policy == FontPolicy::Fallback => {
                #[cfg(all())]
                if let Some(fallback) = crate::pptx::render::backstop_renderer()? {
                    let rendered = fallback.layout_scoped_slide(package, scope)?;
                    return Ok((rendered, Some(fallback)));
                }
                Err(error)
            }
            rendered => Ok((rendered?, None)),
        }
    }

    /// Native hosts draw text from the registered faces' outlines, so a slide
    /// with text needs one; the layout's fontless fallback is for browser hosts.
    fn with_fonts(renderer: &SlideRenderer, rendered: RenderedSlide) -> Result<RenderedSlide> {
        if rendered.display_list.has_glyphs() && renderer.fonts().font_count() == 0 {
            return Err(RenderError::NoFont.into());
        }
        Ok(rendered)
    }

    /// Serializes the deck with all edits applied. Untouched slides keep their
    /// exact source part bytes; edited slides are patched at the XML level.
    /// The container is rebuilt, so the output is not byte-identical to the
    /// source even without edits.
    pub fn save(&self) -> Result<Vec<u8>> {
        #[cfg(any())]
        {
            let scopes = (0..self.slide_ids()?.len())
                .map(|index| slide_scope(&self.session, index))
                .collect::<Result<Vec<_>>>()?;
            self.prepare_fonts(self.session.package(), &scopes)?;
        }
        Ok(self.renderer().save(&self.session)?)
    }

    pub fn encode_state_vector_v1(&self) -> Vec<u8> {
        self.session.encode_state_vector_v1()
    }

    pub fn encode_state_as_update_v1(&self) -> Vec<u8> {
        self.session.encode_state_as_update_v1()
    }

    pub fn encode_diff_v1(&self, remote_state_vector: &[u8]) -> Result<Vec<u8>> {
        Ok(self.session.encode_diff_v1(remote_state_vector)?)
    }

    pub fn undo(&self) -> bool {
        self.session.undo()
    }

    pub fn redo(&self) -> bool {
        self.session.redo()
    }

    pub fn can_undo(&self) -> bool {
        self.session.can_undo()
    }

    pub fn can_redo(&self) -> bool {
        self.session.can_redo()
    }

}

/// Exports PPTX bytes as structured content; anchors address the returned snapshot only.
pub fn export_pptx_structured(
    bytes: &[u8],
    options: &PptxExportOptions,
) -> Result<PptxStructuredContent> {
    Ok(crate::pptx_edit::structured::export_pptx_structured(
        bytes, options,
    )?)
}

/// [`export_pptx_structured`] rendered as Markdown.
pub fn export_pptx_markdown(
    bytes: &[u8],
    options: &PptxExportOptions,
) -> Result<PptxMarkdownContent> {
    Ok(crate::pptx_edit::structured::export_pptx_markdown(bytes, options)?)
}

/// Renders structured content as Markdown.
pub fn render_pptx_markdown(
    content: &PptxStructuredContent,
    options: &crate::pptx_edit::structured::PptxMarkdownOptions,
) -> Result<PptxMarkdownContent> {
    Ok(crate::pptx_edit::structured::render_pptx_markdown(
        content, options,
    )?)
}

/// The stand-in faces a rendered slide drew, with bundled metric-compatible
/// faces reported as such.
pub fn font_substitutions(rendered: &RenderedSlide) -> Vec<FontSubstitution> {
    rendered
        .font_substitutions
        .iter()
        .map(|entry| {
            #[cfg(any())]
            let metric = exav_render_ooxml::fonts::resolve_metric_compat_family(&entry.requested_family)
                .is_some_and(|family| family.eq_ignore_ascii_case(&entry.selected_family));
            #[cfg(not(any()))]
            let metric = false;
            FontSubstitution {
                requested: entry.requested_family.clone(),
                used: entry.selected_family.clone(),
                reason: if metric {
                    SubstitutionReason::MetricCompatible
                } else {
                    SubstitutionReason::Fallback
                },
                runs: entry.runs,
            }
        })
        .collect()
}
