// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::cell::{Cell, RefCell};
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use exav_office_base::ooxml_drawingml::chart::{PlotFont, PlotRect, PlotTextAlign};
use exav_office_base::ooxml_drawingml::{
    ColorValue, GeometryPathCommand, GradientFill, LineEnd, ResolvedCellStyle, ShapeEffects,
    ShapeFill, ShapeOutline, ShapeStyle, StyleReference, TableCellBorder,
    TableCellBorders as StyleCellBorders, TableCellPosition, TableCellStyle, TableStyle,
    TableStyleFlags, Theme, ThemeFormatScheme, get_theme_color, normalize_table_column_widths,
    preset_geometry_to_path, resolve_color_value_to_hex_with_theme,
    resolve_color_value_to_rgba_hex, resolve_theme_font_ref, style_effects, style_fill,
    style_outline, style_reference_color,
};
use exav_office_base::ooxml_text::family_metrics::{
    FamilyMetrics, family_advance, family_cluster_advance, family_composed_kana_advance,
    family_metrics, runs_at_own_widths,
};
use exav_office_base::ooxml_text::{
    CompatFlags, FontId, FontStore, ShapeFeature, ShapedGlyph, WORD_SMALL_CAPS_ADVANCE_SCALE,
    han_script_for_language, paragraph_scripts_with_languages, presentation_break_opportunities,
    shape, single_line_box, uppercase_for_language,
};
use crate::pptx_edit::paragraph::{
    ListCounters, ParagraphCascade, SlideParents, find_placeholder, normalize_placeholder_type,
    slide_number_insertions, slide_number_run_texts, source_paragraph, table_style_text_body,
    table_text_levels,
};
use crate::pptx_edit::{
    DeckSnapshot, ShapeKind, ShapeSnapshot, SlideScope, SlideSnapshot, StorySnapshot, TextStyle,
    style_from_run_properties,
};
use crate::pptx_parse::{
    BlipEffect, Bullet, BulletColor, BulletFont, BulletSize, ChartPart, ChartSpace,
    CustomGeometryPath, GraphicFrameData, LineSpacing, MediaPart, ParagraphProperties, Picture,
    PictureCrop, PictureFill, Placeholder, PptxPackage, RunProperties, ShapeNode, ShapeTransform,
    Slide, SlideLayout, SlideMaster, Table, TableCell, TargetMode, TextAutofit, TextBody, TextCaps,
    TextOverflow, builtin_table_style, effective_color_map,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use unicode_properties::{EmojiStatus, UnicodeEmoji};
use unicode_segmentation::UnicodeSegmentation;

use crate::pptx_render::chart::{ChartFrame, ChartText, chart_primitive};
use crate::pptx_render::fmath;
use crate::pptx_render::{
    CONTRACT_VERSION, CaretStop, GradientStop, GradientType, ImageCrop, ImageEffect, ImageTile,
    Paint, PositionedGlyph, PositionedTextLine, PositionedTextRun, Primitive, Shadow, ShapeAltText,
    Stroke, StrokeEnd, SurfaceDisplayList, TableGrid, TableGridCell, TableHeader, TextAlign,
    TextAnchor, TextLanguage, TextLink, TextLinkTarget, TextParagraph, TextRun, Transform,
};
use exav_office_base::ooxml_metafile::{MetafileDrawing, decode as decode_metafile, is_metafile};

mod pattern;

use pattern::{Hatch, MAX_HATCH_COMMANDS, PatternPaint};

const EMU_PER_CSS_PIXEL: f32 = 9_525.0;
const EMU_PER_POINT: f64 = 12_700.0;
const CSS_PIXELS_PER_POINT: f64 = 96.0 / 72.0;
const PICTURE_FILL: &str = "picture";
// Measured in PDF files exported by PowerPoint. It has no sample of sm or of
// diamond: these are exav's own, in proportion to the others.
const LINE_END_MIN_BASE_PX: f32 = 2.0 / 72.0 * 96.0;
const ANGLE_UNITS_PER_DEGREE: f64 = 60_000.0;
const DEFAULT_INSET_HORIZONTAL_EMU: i64 = 91_440;
const DEFAULT_INSET_VERTICAL_EMU: i64 = 45_720;
const DEFAULT_FONT_SIZE_PT: f32 = 18.0;
/// Size a super/subscript run shapes at, relative to its own `sz`.
const SCRIPT_SIZE_RATIO: f32 = 0.58;
/// `p:bgRef/@idx` counts `a:bgFillStyleLst` entries from here.
const BACKGROUND_FILL_BASE: u32 = 1_001;
/// Measured on PowerPoint 16.113 exports: 1.2 em for every face.
const SINGLE_LINE_PITCH_EM: f32 = 1.2;
const MAX_FONT_BYTES: usize = 64 * 1024 * 1024;
const MAX_FONTS: usize = 256;
const MAX_FONT_REGISTRATIONS: usize = 4_096;
const BROWSER_FONT_ID: u32 = u32::MAX;
pub(crate) const MAX_RENDER_SHAPES: usize = 20_000;
/// How many diagram drawings may be drawn inside one another: the depth that
/// `pptx_edit::deck::MAX_SHAPE_DEPTH` allows a shape tree.
const MAX_DRAWING_DEPTH: usize = 128;
const MAX_TEXT_BYTES: usize = 256 * 1024;
const MAX_TEXT_LINES: usize = 100_000;
const MAX_TEXT_PARAGRAPHS: usize = 20_000;
const MAX_TEXT_RUNS: usize = 100_000;
/// Maximum external href length retained for accessibility, in UTF-16 units.
const MAX_LINK_HREF_UTF16: usize = 8_192;
const MAX_LINK_RELATIONSHIP_ID_BYTES: usize = 256;
const MAX_LINK_SPANS: usize = 1_024;
const MAX_LINK_HREF_BYTES: usize = 256 * 1024;
/// Public corpus peaks near 119 linked runs and relationships per part, a few hundred
/// per display list; this leaves over 100x headroom.
const MAX_LINK_WORK: usize = 65_536;
/// Source paragraphs a joined story paragraph takes its languages from.
const MAX_LANGUAGE_SOURCES: usize = 64;
/// Larger edited shapes save unfitted, as when no fonts are registered.
const MAX_FITTED_TEXT_UTF16: u32 = 65_536;
/// Chart parts one slide may draw, shared across its charts.
pub(crate) const MAX_CHART_PRIMITIVES: usize = 100_000;
/// Metafile fills and strokes one slide may draw, shared across its pictures.
const MAX_METAFILE_PRIMITIVES: usize = 4_000;

#[derive(Debug, Error)]
pub enum RenderError {
    #[error("slide index {0} is outside the deck")]
    SlideNotFound(usize),
    #[error("no font has been registered for slide text")]
    NoFont,
    #[error("font error: {0}")]
    Font(String),
    #[error("render resource limit exceeded: {0}")]
    ResourceLimit(String),
}

#[derive(Clone)]
struct FontFace {
    id: FontId,
    family: String,
    requested_family: String,
    /// The named family's own advance widths, where this face stands in for a
    /// family that does not already run at them.
    widths: Option<&'static FamilyMetrics>,
    /// The same family's `hhea` metrics, which decide where the line box sits.
    line: Option<&'static FamilyMetrics>,
    /// The face whose own metrics size the line when `line` names none: the
    /// face itself, or for a coverage fallback the face of the run it stands in.
    line_id: FontId,
}

fn needs_visible_glyph(character: char) -> bool {
    !character.is_control()
        && !character.is_whitespace()
        && !matches!(
            character as u32,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFF8
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
        )
}

fn emoji_presentation_cluster(cluster: &str) -> bool {
    let text_presentation = cluster.contains('\u{FE0E}');
    cluster.chars().any(|character| {
        matches!(
            character as u32,
            0xFE0F | 0x20E3 | 0x1F1E6..=0x1F1FF | 0x1F3FB..=0x1F3FF
        ) || (!text_presentation && default_emoji_presentation(character))
    }) || cluster.split('\u{200D}').skip(1).any(|part| {
        let Some(character) = part.chars().next() else {
            return false;
        };
        // GB11 identifies pictographs; the ordinary prefix excludes extending marks.
        let pictographic = format!("😀\u{200D}{character}");
        let ordinary = format!("a\u{200D}{character}");
        pictographic.graphemes(true).count() == 1 && ordinary.graphemes(true).count() == 2
    })
}

fn default_emoji_presentation(character: char) -> bool {
    matches!(
        character.emoji_status(),
        EmojiStatus::EmojiPresentation
            | EmojiStatus::EmojiPresentationAndModifierBase
            | EmojiStatus::EmojiPresentationAndEmojiComponent
            | EmojiStatus::EmojiPresentationAndModifierAndEmojiComponent
    )
}

/// A font family the deck asked for that is not registered, the family drawn
/// instead, and the first shape that asked for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FontSubstitution {
    pub requested_family: String,
    pub selected_family: String,
    pub shape_id: String,
    /// Text runs of the slide drawn with the stand-in.
    #[serde(default)]
    pub runs: u32,
}

/// Collects one entry per requested and selected family pair.
#[derive(Default)]
struct SubstitutionLog {
    shape_id: String,
    seen: HashMap<(String, String), usize>,
    entries: Vec<FontSubstitution>,
    metrics_only: bool,
}

impl SubstitutionLog {
    fn enter_shape(&mut self, shape_id: &str) {
        self.shape_id.clear();
        self.shape_id.push_str(shape_id);
    }

    fn with_metrics_only<T>(
        &mut self,
        metrics_only: bool,
        resolve: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let previous = std::mem::replace(&mut self.metrics_only, metrics_only);
        let result = resolve(self);
        self.metrics_only = previous;
        result
    }

    fn record(&mut self, requested: &str, normalized: &str, selected: &str) {
        if normalized.is_empty() {
            return;
        }
        let runs = u32::from(!self.metrics_only);
        let key = (normalized.to_owned(), normalize_family(selected));
        if let Some(&index) = self.seen.get(&key) {
            self.entries[index].runs = self.entries[index].runs.saturating_add(runs);
            return;
        }
        self.seen.insert(key, self.entries.len());
        self.entries.push(FontSubstitution {
            requested_family: requested.trim().to_owned(),
            selected_family: selected.to_owned(),
            shape_id: self.shape_id.clone(),
            runs,
        });
    }
}

struct CachedBaselineStory {
    body: TextBody,
    theme: Theme,
    story: StorySnapshot,
}

pub struct SlideRenderer {
    fonts: FontStore,
    faces: HashMap<(String, bool, bool), FontFace>,
    /// Faces drawn only for characters a run's own face has no glyph for,
    /// with the weight and slant each was registered for.
    coverage_faces: Vec<(bool, bool, FontFace)>,
    /// Coverage faces a requested family reaches before the shared ones.
    #[cfg(any(not(any()), any()))]
    family_coverage_faces: HashMap<String, Vec<(bool, bool, FontFace)>>,
    fallback: Option<FontFace>,
    /// Normalized fallback family.
    fallback_family: Option<String>,
    stand_ins: HashMap<(String, bool, bool), String>,
    font_count: usize,
    browser_coverage_fallback: bool,
    /// Laid-out text reused across display-list builds and slides.
    text_layouts: Mutex<TextLayoutCache>,
    baseline_stories: Mutex<HashMap<String, CachedBaselineStory>>,
}

impl Default for SlideRenderer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(any())]
thread_local! {
    static BROWSER_COVERAGE_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl SlideRenderer {
    pub fn new() -> Self {
        Self {
            fonts: FontStore::new(),
            faces: HashMap::new(),
            coverage_faces: Vec::new(),
            #[cfg(any(not(any()), any()))]
            family_coverage_faces: HashMap::new(),
            fallback: None,
            fallback_family: None,
            stand_ins: HashMap::new(),
            font_count: 0,
            browser_coverage_fallback: false,
            text_layouts: Mutex::new(TextLayoutCache::default()),
            baseline_stories: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_browser_coverage_fallback(&mut self, enabled: bool) -> bool {
        if self.browser_coverage_fallback == enabled {
            return false;
        }
        self.browser_coverage_fallback = enabled;
        if let Ok(cache) = self.text_layouts.get_mut() {
            cache.clear();
        }
        true
    }

    /// Reports `used` when the registered style of `requested` is drawn.
    pub fn register_stand_in(&mut self, requested: &str, used: &str, bold: bool, italic: bool) {
        self.stand_ins
            .insert((normalize_family(requested), bold, italic), used.to_owned());
    }

    pub fn register_font<'a>(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: impl Into<std::borrow::Cow<'a, [u8]>>,
    ) -> Result<u32, RenderError> {
        let bytes = bytes.into();
        if bytes.len() > MAX_FONT_BYTES {
            return Err(RenderError::ResourceLimit(format!(
                "font exceeds {MAX_FONT_BYTES} bytes"
            )));
        }
        self.check_font_budget(&bytes)?;
        let family = family.trim();
        if family.is_empty() {
            return Err(RenderError::Font("font family is empty".to_owned()));
        }
        let id = self
            .fonts
            .register_cow(bytes)
            .map_err(|error| RenderError::Font(error.to_string()))?;
        let requested = normalize_family(family);
        let metrics = family_metrics(&requested, bold, italic);
        let face = FontFace {
            id,
            family: family.to_owned(),
            requested_family: requested.clone(),
            widths: metrics.filter(|metrics| !runs_at_own_widths(&self.fonts, id, metrics)),
            line: metrics.filter(|metrics| !sits_on_own_baseline(&self.fonts, id, metrics)),
            line_id: id,
        };
        let key = (requested, bold, italic);
        self.stand_ins.remove(&key);
        self.faces.insert(key, face.clone());
        self.fallback.get_or_insert(face);
        self.fallback_family
            .get_or_insert_with(|| normalize_family(family));
        self.font_count += 1;
        if let Ok(cache) = self.text_layouts.get_mut() {
            cache.clear();
        }
        Ok(id.to_u32())
    }

    /// Only distinct font bytes count against [`MAX_FONTS`]; the same bytes
    /// under another family or style share the face already held.
    fn check_font_budget(&self, bytes: &[u8]) -> Result<(), RenderError> {
        if self.font_count >= MAX_FONT_REGISTRATIONS {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_FONT_REGISTRATIONS} font registrations"
            )));
        }
        if self.fonts.face_count() >= MAX_FONTS && self.fonts.find_face(bytes).is_none() {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_FONTS} font faces"
            )));
        }
        Ok(())
    }

    /// Registers a face drawn only where a run's own face has no glyph, the way
    /// PowerPoint reaches for a script's font when the named one cannot draw a
    /// character. The first registered face that covers a character draws it.
    pub fn register_fallback_font<'a>(
        &mut self,
        family: &str,
        bold: bool,
        italic: bool,
        bytes: impl Into<std::borrow::Cow<'a, [u8]>>,
    ) -> Result<u32, RenderError> {
        let bytes = bytes.into();
        if bytes.len() > MAX_FONT_BYTES {
            return Err(RenderError::ResourceLimit(format!(
                "font exceeds {MAX_FONT_BYTES} bytes"
            )));
        }
        self.check_font_budget(&bytes)?;
        let family = family.trim();
        if family.is_empty() {
            return Err(RenderError::Font("font family is empty".to_owned()));
        }
        let id = self
            .fonts
            .register_cow(bytes)
            .map_err(|error| RenderError::Font(error.to_string()))?;
        self.coverage_faces.push((
            bold,
            italic,
            FontFace {
                id,
                family: family.to_owned(),
                requested_family: normalize_family(family),
                widths: None,
                line: None,
                line_id: id,
            },
        ));
        self.font_count += 1;
        if let Ok(cache) = self.text_layouts.get_mut() {
            cache.clear();
        }
        Ok(id.to_u32())
    }

    #[cfg(any(not(any()), any()))]
    fn coverage_candidates<'a>(
        &'a self,
        face: &FontFace,
    ) -> impl Iterator<Item = &'a (bool, bool, FontFace)> + Clone {
        self.family_coverage_faces
            .get(&face.requested_family)
            .into_iter()
            .flatten()
            .chain(&self.coverage_faces)
    }

    #[cfg(not(any(not(any()), any())))]
    fn coverage_candidates<'a>(
        &'a self,
        _face: &FontFace,
    ) -> impl Iterator<Item = &'a (bool, bool, FontFace)> + Clone {
        self.coverage_faces.iter()
    }

    /// The fallback face that draws `character` for a run in `face`: one of the
    /// same weight and slant where there is one, sized on the run's own line.
    fn coverage_face(
        &self,
        face: &FontFace,
        character: char,
        bold: bool,
        italic: bool,
    ) -> Option<FontFace> {
        let covering = || {
            self.coverage_candidates(face).filter(|(_, _, candidate)| {
                self.fonts.covers(candidate.id, character).unwrap_or(false)
            })
        };
        covering()
            .find(|(face_bold, face_italic, _)| (*face_bold, *face_italic) == (bold, italic))
            .or_else(|| covering().find(|(face_bold, _, _)| *face_bold == bold))
            .or_else(|| covering().next())
            .map(|(_, _, candidate)| FontFace {
                line: face.line,
                line_id: face.line_id,
                ..candidate.clone()
            })
    }

    /// Where `text` in `face` needs a fallback: each piece's byte start and the
    /// face that draws it, `None` for `face` itself. Spaces and punctuation
    /// stay with the fallback text around them.
    fn coverage_pieces(
        &self,
        face: &FontFace,
        text: &str,
        bold: bool,
        italic: bool,
    ) -> Vec<(usize, Option<FontFace>)> {
        let mut pieces: Vec<(usize, Option<FontFace>)> = Vec::new();
        if self.coverage_candidates(face).next().is_none()
            || text
                .chars()
                .all(|character| self.fonts.covers(face.id, character).unwrap_or(true))
        {
            return vec![(0, None)];
        }
        for (index, character) in text.char_indices() {
            let current = pieces.last().and_then(|(_, face)| face.as_ref());
            let own = self.fonts.covers(face.id, character).unwrap_or(true);
            let neutral = character.is_whitespace() || character.is_ascii_punctuation();
            let chosen = match current {
                Some(current)
                    if neutral && self.fonts.covers(current.id, character).unwrap_or(false) =>
                {
                    Some(current.clone())
                }
                _ if own => None,
                _ => {
                    let found = self.coverage_face(face, character, bold, italic);
                    if found.is_none() {
                        exav_office_base::shim::guard::missing_glyph(character);
                    }
                    found
                }
            };
            let same = pieces.last().is_some_and(|(_, last)| {
                last.as_ref().map(|face| face.id) == chosen.as_ref().map(|face| face.id)
            });
            if !same {
                pieces.push((index, chosen));
            }
        }
        pieces
    }

    fn browser_covers(&self, id: FontId, character: char) -> Result<bool, exav_office_base::ooxml_text::FontError> {
        #[cfg(any())]
        BROWSER_COVERAGE_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
        self.fonts.covers(id, character)
    }

    fn browser_coverage_face(
        &self,
        face: &FontFace,
        cluster: &str,
        bold: bool,
        italic: bool,
    ) -> Option<FontFace> {
        let covers = |candidate: &FontFace| {
            cluster
                .chars()
                .filter(|character| needs_visible_glyph(*character))
                .all(|character| {
                    self.browser_covers(candidate.id, character)
                        .unwrap_or(false)
                })
        };
        let covering = || {
            self.coverage_candidates(face)
                .filter(|(_, _, candidate)| covers(candidate))
        };
        let registered = || {
            covering()
                .find(|(face_bold, face_italic, _)| (*face_bold, *face_italic) == (bold, italic))
                .or_else(|| covering().find(|(face_bold, _, _)| *face_bold == bold))
                .or_else(|| covering().next())
                .map(|(_, _, candidate)| candidate)
        };
        (!emoji_presentation_cluster(cluster))
            .then(registered)
            .flatten()
            .map(|candidate| FontFace {
                widths: None,
                line: face.line,
                line_id: face.line_id,
                ..candidate.clone()
            })
            .or_else(|| {
                cluster.chars().any(needs_visible_glyph).then(|| FontFace {
                    id: FontId::from_u32(BROWSER_FONT_ID),
                    ..face.clone()
                })
            })
    }

    fn browser_coverage_pieces(
        &self,
        face: &FontFace,
        text: &str,
        bold: bool,
        italic: bool,
    ) -> Vec<(usize, Option<FontFace>)> {
        let promoted = self
            .coverage_candidates(face)
            .any(|(_, _, coverage)| coverage.id == face.id);
        let mut pieces: Vec<(usize, Option<FontFace>)> = Vec::new();
        if text
            .chars()
            .all(|character| self.browser_covers(face.id, character).unwrap_or(true))
            && !(promoted && text.graphemes(true).any(emoji_presentation_cluster))
        {
            return vec![(0, None)];
        }
        for (index, cluster) in text.grapheme_indices(true) {
            let current = pieces.last().and_then(|(_, face)| face.as_ref());
            let own = cluster
                .chars()
                .filter(|character| needs_visible_glyph(*character))
                .all(|character| self.browser_covers(face.id, character).unwrap_or(true))
                && !(promoted && emoji_presentation_cluster(cluster));
            let neutral = cluster
                .chars()
                .all(|character| character.is_whitespace() || character.is_ascii_punctuation());
            let chosen = match current {
                Some(current)
                    if neutral
                        && cluster.chars().all(|character| {
                            self.browser_covers(current.id, character).unwrap_or(false)
                        }) =>
                {
                    Some(current.clone())
                }
                _ if own => None,
                _ => self.browser_coverage_face(face, cluster, bold, italic),
            };
            let same = pieces.last().is_some_and(|(_, last)| {
                last.as_ref().map(|face| face.id) == chosen.as_ref().map(|face| face.id)
            });
            if !same {
                pieces.push((index, chosen));
            }
        }
        pieces
    }

    /// Splits `run` where its face has no glyph and a fallback does, so each
    /// part is shaped, measured and drawn in a face that can draw it.
    fn split_by_coverage(&self, run: ResolvedRun, out: &mut Vec<ResolvedRun>) {
        let pieces = if self.browser_coverage_fallback {
            self.browser_coverage_pieces(
                &run.style.face,
                &run.text,
                run.style.bold,
                run.style.italic,
            )
        } else {
            self.coverage_pieces(&run.style.face, &run.text, run.style.bold, run.style.italic)
        };
        split_coverage_pieces(run, pieces, out);
    }

    /// The store holding every registered face, so a raster backend can resolve
    /// the `font_id`s the display list references.
    pub fn fonts(&self) -> &FontStore {
        &self.fonts
    }

    /// First registered face for placeholder labels.
    pub fn fallback_font(&self) -> Option<FontId> {
        self.fallback
            .as_ref()
            .or_else(|| self.coverage_faces.first().map(|(_, _, face)| face))
            .map(|face| face.id)
    }

    pub fn layout_slide(
        &self,
        package: &PptxPackage,
        deck: &DeckSnapshot,
        slide_index: usize,
    ) -> Result<RenderedSlide, RenderError> {
        let deck_slide = deck
            .slides
            .get(slide_index)
            .ok_or(RenderError::SlideNotFound(slide_index))?;
        self.layout_resolved(
            package,
            deck_slide,
            &deck
                .slides
                .iter()
                .map(|slide| slide.source_part_path.clone())
                .collect::<Vec<_>>(),
            deck.width_emu,
            deck.height_emu,
            slide_index,
            None,
        )
    }

    /// Render one slide from a [`pptx_edit::DeckSession::slide_scope`] snapshot,
    /// which materializes only that slide instead of the whole deck.
    pub fn layout_scoped_slide(
        &self,
        package: &PptxPackage,
        scope: &SlideScope,
    ) -> Result<RenderedSlide, RenderError> {
        self.layout_resolved(
            package,
            &scope.slide,
            &scope.slide_part_paths,
            scope.width_emu,
            scope.height_emu,
            scope.index,
            None,
        )
    }

    /// returns a superset of layout's requested faces, including faces skipped by
    /// shape or operation budgets or chart labels with no room.
    #[doc(hidden)]
    pub fn requested_font_faces(
        &self,
        package: &PptxPackage,
        scopes: &[SlideScope],
    ) -> Result<Vec<(String, bool, bool)>, RenderError> {
        Ok(self
            .requested_font_faces_with_scripts(package, scopes)?
            .into_iter()
            .map(|face| (face.family, face.bold, face.italic))
            .collect())
    }

    #[doc(hidden)]
    pub fn requested_font_faces_with_scripts(
        &self,
        package: &PptxPackage,
        scopes: &[SlideScope],
    ) -> Result<Vec<RequestedFontFace>, RenderError> {
        let mut requests = FontRequests::default();
        for scope in scopes {
            let SlideParents {
                slide: parsed_slide,
                layout,
                master,
            } = SlideParents::resolve(
                package,
                scope.slide.source_part_path.as_deref(),
                scope.slide.layout_part_path.as_deref(),
            );
            let theme = Theme {
                color_map: effective_color_map(parsed_slide, layout, master),
                ..slide_theme_part(package, master)
                    .map(|part| part.theme.clone())
                    .unwrap_or_default()
            };
            let mut walker = FontRequestWalker {
                scope: TextScope {
                    package,
                    theme: &theme,
                    parsed_slide,
                    layout,
                    master,
                    slide_number: i64::from(package.presentation.first_slide_num)
                        + scope.index as i64,
                },
                requests: &mut requests,
                shape_count: 0,
                active_drawings: HashSet::new(),
            };
            for (shape, stable_id, _) in inherited_shapes(parsed_slide, layout, master) {
                walker.parsed_shape(shape, &stable_id, Space::root())?;
            }
            for shape in &scope.slide.shapes {
                walker.snapshot_shape(shape, Space::root())?;
            }
        }
        Ok(requests.faces)
    }

    #[allow(clippy::too_many_arguments)]
    fn layout_resolved(
        &self,
        package: &PptxPackage,
        deck_slide: &SlideSnapshot,
        slide_part_paths: &[Option<String>],
        width_emu: i64,
        height_emu: i64,
        slide_index: usize,
        shape_filter: Option<&HashSet<String>>,
    ) -> Result<RenderedSlide, RenderError> {
        let SlideParents {
            slide: parsed_slide,
            layout,
            master,
        } = SlideParents::resolve(
            package,
            deck_slide.source_part_path.as_deref(),
            deck_slide.layout_part_path.as_deref(),
        );
        let theme_part = slide_theme_part(package, master);
        let default_theme = Theme::default();
        let base_theme = theme_part.map(|part| &part.theme).unwrap_or(&default_theme);
        // The slot mapping is per slide, not per theme part.
        let color_map = effective_color_map(parsed_slide, layout, master);
        let mapped_theme;
        let theme = if color_map.is_identity() {
            base_theme
        } else {
            mapped_theme = Theme {
                color_map,
                ..base_theme.clone()
            };
            &mapped_theme
        };
        let default_format_scheme = ThemeFormatScheme::default();
        let format_scheme = theme_part
            .map(|part| &part.format_scheme)
            .unwrap_or(&default_format_scheme);
        let slide_background = if deck_slide.background_edited {
            Some(BackgroundSource::from_edit(deck_slide.background.as_ref()))
        } else {
            parsed_slide.map(BackgroundSource::from_slide)
        };
        let backgrounds = if shape_filter.is_none() {
            [
                slide_background,
                layout.map(BackgroundSource::from_layout),
                master.map(BackgroundSource::from_master),
            ]
        } else {
            [None, None, None]
        };
        let background_source = backgrounds
            .iter()
            .flatten()
            .find(|source| source.is_declared());
        let background_fill = background_source.and_then(|source| match source.reference {
            Some(reference) => Some(style_fill(format_scheme, reference, theme)),
            None => source.fill.cloned(),
        });
        let background_picture = background_source.and_then(|source| {
            source.picture.or_else(|| {
                let index = source.reference?.index.checked_sub(BACKGROUND_FILL_BASE)?;
                theme_part?
                    .background_pictures
                    .get(index as usize)?
                    .as_ref()
            })
        });
        // A referenced picture style carries no colour of its own, so keep the
        // reference's own colour for the fills we cannot paint, such as a tile.
        let background = background_fill
            .as_ref()
            .and_then(|fill| paint(fill, theme))
            .or_else(|| {
                background_source
                    .and_then(|source| source.fill)
                    .and_then(|fill| paint(fill, theme))
            })
            .filter(|paint| !is_invisible(paint))
            .or_else(|| {
                shape_filter.is_none().then(|| Paint::Solid {
                    color: "#ffffff".to_owned(),
                })
            });
        let width = slide_extent_px(width_emu);
        let height = slide_extent_px(height_emu);
        let mut builder = LayoutBuilder {
            renderer: self,
            slide_part_paths,
            package,
            theme,
            format_scheme,
            theme_part_path: theme_part.map(|part| part.part_path.as_str()),
            master,
            master_other_style_levels: None,
            layout,
            parsed_slide,
            shape_filter,
            primitives: Vec::new(),
            alt_text: BTreeMap::new(),
            alt_scope: AltScope::default(),
            title_shape: None,
            hit_regions: Vec::new(),
            autofit: HashMap::new(),
            substitutions: SubstitutionLog::default(),
            shape_count: 0,
            active_drawings: HashSet::new(),
            line_count: 0,
            chart_budget: MAX_CHART_PRIMITIVES,
            link_budget: LinkBudget::default(),
            metafile_budget: MAX_METAFILE_PRIMITIVES,
            metafile_bytes: 32 * 1024 * 1024,
            metafiles: HashMap::new(),
            media_parts: None,
            chart_parts: None,
            slide_number: i64::from(package.presentation.first_slide_num) + slide_index as i64,
            slide_width: width,
            slide_height: height,
            background_paint: background.clone(),
            background_picture: background_picture.cloned(),
            hatch_shape_count: 0,
            hatch_commands_left: MAX_HATCH_COMMANDS,
        };
        let root_space = Space::root();
        if shape_filter.is_none()
            && let Some(picture) = background_picture
            && let Some(asset_id) = picture.media_part_path.clone()
        {
            let background_dpi = builder
                .media_part(&asset_id)
                .and_then(|part| image_dpi(&part.bytes));
            let tile = picture_fill_tile(picture, background_dpi);
            let (crop, destination) = picture_fill_crop(picture).placement(0.0, 0.0, width, height);
            let destination = if tile.is_some() { None } else { destination };
            builder.primitives.push(Primitive::Image {
                geometry_fallback: false,
                object_id: 0,
                shape_id: None,
                name: "Background".to_owned(),
                x: 0.0,
                y: 0.0,
                w: width,
                h: height,
                asset_id: Some(asset_id),
                effects: image_effects_with_placeholder(
                    &picture.effects,
                    theme,
                    background_source.and_then(|source| source.reference),
                ),
                crop,
                destination,
                tile,
                path: None,
                stroke: None,
                shadow: None,
                transform: Transform::default(),
            });
        }
        if shape_filter.is_none() {
            for (shape, stable_id, part) in inherited_shapes(parsed_slide, layout, master) {
                match builder.render_parsed_shape(shape, &stable_id, root_space, false, part) {
                    Err(RenderError::NoFont) => return Err(RenderError::NoFont),
                    Err(_) => {
                        exav_office_base::shim::guard::left_out(exav_office_base::shim::guard::Reason::LeftOut);
                    }
                    Ok(_) => {}
                }
            }
        }
        for shape in &deck_slide.shapes {
            match builder.render_snapshot_shape(shape, root_space) {
                Err(RenderError::NoFont) => return Err(RenderError::NoFont),
                Err(_) => {
                    exav_office_base::shim::guard::left_out(exav_office_base::shim::guard::Reason::LeftOut);
                }
                Ok(_) => {}
            }
        }
        Ok(RenderedSlide {
            display_list: SurfaceDisplayList {
                contract_version: CONTRACT_VERSION,
                width,
                height,
                background,
                primitives: builder.primitives,
                alt_text: builder.alt_text,
                title_shape: builder.title_shape,
            },
            font_substitutions: builder.substitutions.entries,
            hit_regions: builder.hit_regions,
            autofit: builder.autofit,
        })
    }

    #[doc(hidden)]
    pub fn save(&self, session: &crate::pptx_edit::DeckSession) -> crate::pptx_edit::EditResult<Vec<u8>> {
        if self.fallback_font().is_none() {
            return session.save();
        }
        session.save_with_autofit_resolver(|snapshot, baseline| {
            let mut autofit = HashMap::new();
            for (index, slide) in snapshot.slides.iter().enumerate() {
                let base = baseline.slides.iter().find(|base| base.id == slide.id);
                let parents = SlideParents::resolve(
                    session.package(),
                    slide.source_part_path.as_deref(),
                    slide.layout_part_path.as_deref(),
                );
                let shape_ids = autofit_edited_shapes(
                    &slide.shapes,
                    base.map_or(&[], |base| &base.shapes),
                    &parents,
                );
                if shape_ids.is_empty() {
                    continue;
                }
                let rendered = self
                    .layout_resolved(
                        session.package(),
                        slide,
                        &snapshot
                            .slides
                            .iter()
                            .map(|slide| slide.source_part_path.clone())
                            .collect::<Vec<_>>(),
                        snapshot.width_emu,
                        snapshot.height_emu,
                        index,
                        Some(&shape_ids),
                    )
                    .map_err(|error| crate::pptx_edit::EditError::Write(error.to_string()))?;
                autofit.extend(rendered.autofit);
            }
            Ok(autofit)
        })
    }

    fn story_edited(&self, story: &StorySnapshot, body: &TextBody, theme: &Theme) -> bool {
        let Ok(mut cache) = self.baseline_stories.lock() else {
            return crate::pptx_edit::baseline_story(&story.id, body, Some(theme))
                .is_ok_and(|baseline| baseline != *story);
        };
        if let Some(cached) = cache.get(&story.id)
            && cached.body == *body
            && cached.theme == *theme
        {
            return cached.story != *story;
        }
        let Ok(baseline) = crate::pptx_edit::baseline_story(&story.id, body, Some(theme)) else {
            return false;
        };
        let edited = baseline != *story;
        if cache.len() >= 128 {
            cache.clear();
        }
        cache.insert(
            story.id.clone(),
            CachedBaselineStory {
                body: body.clone(),
                theme: theme.clone(),
                story: baseline,
            },
        );
        edited
    }

    /// Whether a face was registered under `family` itself, rather than one
    /// resolution would fall back to.
    fn has_face_for(&self, family: &str) -> bool {
        let requested = normalize_family(family);
        self.faces.keys().any(|(name, _, _)| *name == requested)
    }

    fn resolve_face(
        &self,
        family: &str,
        bold: bool,
        italic: bool,
        substitutions: &mut SubstitutionLog,
    ) -> Result<FontFace, RenderError> {
        let requested = normalize_family(family);
        if self.font_count == 0 {
            let metrics = family_metrics(&requested, bold, italic)
                .unwrap_or_else(|| family_metrics("aptos", bold, italic).unwrap());
            substitutions.record(family, &requested, "sans-serif");
            return Ok(FontFace {
                id: FontId::from_u32(BROWSER_FONT_ID),
                family: family.to_owned(),
                requested_family: requested,
                widths: Some(metrics),
                line: Some(metrics),
                line_id: FontId::from_u32(BROWSER_FONT_ID),
            });
        }
        let styles = [
            (bold, italic),
            (bold, false),
            (false, italic),
            (false, false),
        ];
        for (face_bold, face_italic) in styles {
            let key = (requested.clone(), face_bold, face_italic);
            if let Some(face) = self.faces.get(&key) {
                if let Some(used) = self.stand_ins.get(&key) {
                    substitutions.record(family, &requested, used);
                }
                return Ok(if (face_bold, face_italic) == (bold, italic) {
                    face.clone()
                } else {
                    self.with_requested_metrics(face, &requested, bold, italic)
                });
            }
        }
        let (face, used) = self
            .faces
            .iter()
            .filter(|((name, _, _), _)| Some(name) == self.fallback_family.as_ref())
            .min_by_key(|((_, face_bold, face_italic), _)| {
                (
                    2 * u8::from(*face_bold != bold) + u8::from(*face_italic != italic),
                    *face_bold,
                    *face_italic,
                )
            })
            .map(|(key, face)| {
                let used = self
                    .stand_ins
                    .get(key)
                    .map_or(face.family.as_str(), String::as_str);
                (face, used)
            })
            .or_else(|| {
                self.coverage_faces
                    .iter()
                    .min_by_key(|(face_bold, face_italic, _)| {
                        2 * u8::from(*face_bold != bold) + u8::from(*face_italic != italic)
                    })
                    .map(|(_, _, face)| (face, face.family.as_str()))
            })
            .ok_or(RenderError::NoFont)?;
        if normalize_family(used) != requested {
            substitutions.record(family, &requested, used);
        }
        Ok(self.with_requested_metrics(face, &requested, bold, italic))
    }

    fn with_requested_metrics(
        &self,
        face: &FontFace,
        requested: &str,
        bold: bool,
        italic: bool,
    ) -> FontFace {
        let metrics = family_metrics(requested, bold, italic);
        FontFace {
            requested_family: requested.to_owned(),
            widths: metrics.filter(|metrics| !runs_at_own_widths(&self.fonts, face.id, metrics)),
            line: metrics.filter(|metrics| !sits_on_own_baseline(&self.fonts, face.id, metrics)),
            ..face.clone()
        }
    }
}

fn autofit_edited_shapes(
    current: &[ShapeSnapshot],
    baseline: &[ShapeSnapshot],
    parents: &SlideParents<'_>,
) -> HashSet<String> {
    let mut edited = HashSet::new();
    collect_autofit_edited_shapes(current, baseline, parents, &mut edited);
    edited
}

fn collect_autofit_edited_shapes(
    current: &[ShapeSnapshot],
    baseline: &[ShapeSnapshot],
    parents: &SlideParents<'_>,
    edited: &mut HashSet<String>,
) -> bool {
    let mut has_edits = false;
    let mut baseline_by_id = HashMap::with_capacity(baseline.len());
    for shape in baseline {
        baseline_by_id.entry(shape.id.as_str()).or_insert(shape);
    }
    for shape in current {
        let base = baseline_by_id.get(shape.id.as_str()).copied();
        let child_edited = collect_autofit_edited_shapes(
            &shape.children,
            base.map_or(&[], |base| &base.children),
            parents,
            edited,
        );
        if child_edited && shape.kind == ShapeKind::Group {
            edited.insert(shape.id.clone());
        }
        has_edits |= child_edited;
        if base.is_some_and(|base| base.text_stories == shape.text_stories) {
            continue;
        }
        let text_utf16 = shape.text_stories.iter().fold(0_u32, |length, story| {
            length.saturating_add(story.length.saturating_sub(1))
        });
        if text_utf16 > MAX_FITTED_TEXT_UTF16 {
            continue;
        }
        let original = parents
            .slide
            .and_then(|slide| find_node(&slide.shapes, shape.source_id));
        let layout = shape.placeholder.as_ref().and_then(|placeholder| {
            parents
                .layout
                .and_then(|layout| find_placeholder(&layout.shapes, placeholder))
        });
        let master = shape.placeholder.as_ref().and_then(|placeholder| {
            parents
                .master
                .and_then(|master| find_placeholder(&master.shapes, placeholder))
        });
        let has_normal_autofit = match (shape.source_id, shape.autofit) {
            (0, Some(crate::pptx_edit::TextAutofitMode::Normal)) => true,
            (0, Some(crate::pptx_edit::TextAutofitMode::None)) => false,
            _ => matches!(
                [original, layout, master]
                    .into_iter()
                    .flatten()
                    .find_map(|node| node_text(node)?.autofit.as_ref()),
                Some(TextAutofit::Normal { .. })
            ),
        };
        if has_normal_autofit {
            edited.insert(shape.id.clone());
            has_edits = true;
        }
    }
    has_edits
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum HitTestResult {
    Shape {
        shape_id: String,
    },
    Text {
        shape_id: String,
        story_id: String,
        position: u32,
    },
}

/// The first of slide, layout and master that declares `p:bg`.
struct BackgroundSource<'a> {
    fill: Option<&'a ShapeFill>,
    picture: Option<&'a PictureFill>,
    reference: Option<&'a StyleReference>,
}

impl<'a> BackgroundSource<'a> {
    /// An edited slide background, which replaces the part's `p:bg` whole.
    fn from_edit(fill: Option<&'a ShapeFill>) -> Self {
        Self {
            fill,
            picture: None,
            reference: None,
        }
    }

    fn from_slide(slide: &'a Slide) -> Self {
        Self {
            fill: slide.background.as_ref(),
            picture: slide.background_picture.as_deref(),
            reference: slide.background_reference.as_ref(),
        }
    }

    fn from_layout(layout: &'a SlideLayout) -> Self {
        Self {
            fill: layout.background.as_ref(),
            picture: layout.background_picture.as_deref(),
            reference: layout.background_reference.as_ref(),
        }
    }

    fn from_master(master: &'a SlideMaster) -> Self {
        Self {
            fill: master.background.as_ref(),
            picture: master.background_picture.as_deref(),
            reference: master.background_reference.as_ref(),
        }
    }

    fn is_declared(&self) -> bool {
        self.fill.is_some_and(|fill| fill.pattern.is_none())
            || self.picture.is_some()
            || self.reference.is_some()
    }
}

pub struct RenderedSlide {
    pub display_list: SurfaceDisplayList,
    /// Families the slide asked for that no registered face matched.
    pub font_substitutions: Vec<FontSubstitution>,
    hit_regions: Vec<HitRegion>,
    autofit: HashMap<String, TextAutofit>,
}

impl RenderedSlide {
    pub fn hit_test(&self, x: f32, y: f32) -> Option<HitTestResult> {
        if !x.is_finite() || !y.is_finite() {
            return None;
        }
        for region in self.hit_regions.iter().rev() {
            let (shape_x, shape_y) = region.local_point(x, y);
            let inside_frame = region.rect.contains(shape_x, shape_y);
            let inside_text = if let Some(text) = &region.text {
                let (text_x, text_y) = text.local_point(x, y);
                let inside_text =
                    inside_frame || (text.overflow && region.hit_rect.contains(text_x, text_y));
                if inside_text
                    && let Some(line) = nearest_line(&text.lines, text_x, text_y)
                    && let Some(caret) = line.caret_stops.iter().min_by(|left, right| {
                        (left.x - text_x).abs().total_cmp(&(right.x - text_x).abs())
                    })
                {
                    return Some(HitTestResult::Text {
                        shape_id: region.shape_id.clone(),
                        story_id: text.story_id.clone(),
                        position: caret.position,
                    });
                }
                inside_text
            } else {
                false
            };
            let inside_shape = region
                .bent_connector
                .as_ref()
                .map_or(inside_frame, |connector| {
                    connector.contains(shape_x, shape_y)
                });
            if !inside_text && !inside_shape {
                continue;
            }
            return Some(HitTestResult::Shape {
                shape_id: region.shape_id.clone(),
            });
        }
        None
    }
}

fn slide_theme_part<'a>(
    package: &'a PptxPackage,
    master: Option<&SlideMaster>,
) -> Option<&'a crate::pptx_parse::ThemePart> {
    master
        .and_then(|master| master.theme_part_path.as_deref())
        .and_then(|path| package.themes.iter().find(|theme| theme.part_path == path))
        .or_else(|| package.themes.first())
}

fn inherited_shapes<'a>(
    slide: Option<&Slide>,
    layout: Option<&'a SlideLayout>,
    master: Option<&'a SlideMaster>,
) -> impl Iterator<Item = (&'a ShapeNode, String, &'a str)> {
    let show_layout = slide.is_none_or(|slide| slide.show_master_shapes);
    let show_master = show_layout && layout.is_none_or(|layout| layout.show_master_shapes);
    let master_shapes = master
        .filter(|_| show_master)
        .into_iter()
        .flat_map(|master| {
            master
                .shapes
                .iter()
                .enumerate()
                .filter(|(_, shape)| node_placeholder(shape).is_none())
                .map(move |(index, shape)| {
                    (
                        shape,
                        format!("master:{}:{index}", master.part_path),
                        master.part_path.as_str(),
                    )
                })
        });
    let layout_shapes = layout
        .filter(|_| show_layout)
        .into_iter()
        .flat_map(|layout| {
            layout
                .shapes
                .iter()
                .enumerate()
                .filter(|(_, shape)| node_placeholder(shape).is_none())
                .map(move |(index, shape)| {
                    (
                        shape,
                        format!("layout:{}:{index}", layout.part_path),
                        layout.part_path.as_str(),
                    )
                })
        });
    master_shapes.chain(layout_shapes)
}

/// The alternative text a group passes down to the shapes inside it.
#[derive(Clone, Default)]
struct AltScope {
    group: Option<String>,
    decorative: bool,
}

#[derive(Clone, Copy)]
struct TextScope<'a> {
    package: &'a PptxPackage,
    theme: &'a Theme,
    parsed_slide: Option<&'a Slide>,
    layout: Option<&'a SlideLayout>,
    master: Option<&'a SlideMaster>,
    slide_number: i64,
}

impl<'a> TextScope<'a> {
    fn snapshot_nodes(&self, shape: &ShapeSnapshot) -> [Option<&'a ShapeNode>; 3] {
        let original = (shape.source_id != 0)
            .then(|| {
                self.parsed_slide
                    .and_then(|slide| find_node(&slide.shapes, shape.source_id))
            })
            .flatten();
        let layout = shape.placeholder.as_ref().and_then(|placeholder| {
            self.layout
                .and_then(|layout| find_placeholder(&layout.shapes, placeholder))
        });
        let master = shape.placeholder.as_ref().and_then(|placeholder| {
            self.master
                .and_then(|master| find_placeholder(&master.shapes, placeholder))
        });
        [original, layout, master]
    }

    fn cascade<'b>(
        &self,
        nodes: [Option<&'b ShapeNode>; 3],
        placeholder: Option<&'b Placeholder>,
        fit_to_box: bool,
    ) -> BodyCascade<'b>
    where
        'a: 'b,
    {
        BodyCascade {
            fit_to_box,
            autofit_override: None,
            insets_override: None,
            primary: nodes[0].and_then(node_text),
            layout: nodes[1].and_then(node_text),
            master: nodes[2].and_then(node_text),
            master_slide: self.master,
            default_style: &self.package.presentation.default_text_style,
            default_paragraph: self.package.presentation.default_text_paragraph.as_deref(),
            placeholder,
            has_custom_prompt: self.layout.zip(nodes[1]).is_some_and(|(layout, node)| {
                self.package
                    .layout_placeholder_has_custom_prompt(&layout.part_path, node.id())
            }),
            style_color: shape_style_color(nodes[0]),
        }
    }
}

struct TableStyleScope<'a> {
    style: Option<&'a TableStyle>,
    flags: TableStyleFlags,
}

impl<'a> TableStyleScope<'a> {
    fn new(package: &'a PptxPackage, table: &Table) -> Self {
        Self {
            style: table.properties.style_id.as_deref().and_then(|id| {
                package
                    .table_styles
                    .style(Some(id))
                    .or_else(|| builtin_table_style(id))
            }),
            flags: TableStyleFlags {
                first_row: table.properties.first_row,
                last_row: table.properties.last_row,
                first_column: table.properties.first_col,
                last_column: table.properties.last_col,
                band_row: table.properties.band_row,
            },
        }
    }

    fn cell(
        &self,
        position: TableCellPosition,
        cell: &TableCell,
        span: usize,
        row_span: usize,
    ) -> ResolvedCellStyle {
        let resolve = |position| {
            self.style
                .map(|style| style.resolve_cell(self.flags, position))
                .unwrap_or_default()
        };
        let mut style = resolve(position);
        if span > 1 || row_span > 1 {
            let far = resolve(TableCellPosition {
                row: position.row + row_span - 1,
                column: position.column + span - 1,
                ..position
            });
            style.right = far.right;
            style.bottom = far.bottom;
        }
        style.apply_cell_style(&direct_cell_style(cell));
        style
    }
}

#[derive(Default)]
struct FontRequests {
    seen: HashMap<(String, bool, bool), usize>,
    faces: Vec<RequestedFontFace>,
}

impl FontRequests {
    fn record(&mut self, mut request: RequestedFontFace, scripts: &[String]) {
        let normalized = normalize_family(&request.family);
        if normalized.is_empty() {
            return;
        }
        let index = *self
            .seen
            .entry((normalized, request.bold, request.italic))
            .or_insert_with(|| {
                request.family = request.family.trim().to_owned();
                self.faces.push(request);
                self.faces.len() - 1
            });
        for script in scripts {
            if !self.faces[index].scripts.contains(script) {
                self.faces[index].scripts.push(script.clone());
            }
        }
    }

    fn content(
        &mut self,
        theme: &Theme,
        content: &TextContent,
        cascade: BodyCascade<'_>,
    ) -> Result<(), RenderError> {
        let mut numbering = ListCounters::default();
        for source in paragraph_sources(content, cascade)? {
            let fallback = source.properties.default_run.as_ref();
            let first = match source.paragraph.runs.first() {
                Some(run) => resolve_font_request(theme, &run.style, fallback),
                None => {
                    let end_style = source
                        .end_properties
                        .map(|end| style_from_properties(end, theme))
                        .unwrap_or_default();
                    resolve_font_request(theme, &end_style, fallback)
                }
            };
            let end_language = source.paragraph.end_language.as_deref().or_else(|| {
                source
                    .end_properties
                    .and_then(|properties| properties.language.as_deref())
            });
            let style_language = source
                .properties
                .default_run
                .as_ref()
                .and_then(|properties| properties.language.as_deref());
            let mut pieces: Vec<(&str, Option<&str>)> = Vec::new();
            let mut spans = Vec::with_capacity(source.paragraph.runs.len());
            for run in &source.paragraph.runs {
                let start = pieces.len();
                push_language_pieces(&mut pieces, run, end_language, style_language);
                spans.push(start..pieces.len());
            }
            let paragraph_scripts = paragraph_scripts_with_languages(pieces.iter().copied(), false);
            let text_context: Vec<String> = paragraph_scripts_with_languages(
                pieces.iter().map(|&(text, _)| (text, None)),
                false,
            )
            .into_iter()
            .filter(|script| matches!(script.as_str(), "cjk-jp" | "cjk-kr"))
            .collect();
            self.record(first.clone(), &[]);
            let mut decided: Vec<(&str, Option<&str>)> = Vec::new();
            let mut undecided: Vec<(&str, Option<&str>)> = Vec::new();
            for (run, span) in source.paragraph.runs.iter().zip(spans) {
                decided.clear();
                undecided.clear();
                for &piece in &pieces[span] {
                    if piece.1.is_some() {
                        decided.push(piece);
                    } else {
                        undecided.push(piece);
                    }
                }
                let mut scripts =
                    paragraph_scripts_with_languages(undecided.iter().copied(), false);
                if !text_context.is_empty() && scripts.iter().any(|script| script == "cjk-sc") {
                    scripts.retain(|script| script != "cjk-sc");
                    for script in &text_context {
                        if !scripts.contains(script) {
                            scripts.push(script.clone());
                        }
                    }
                }
                for script in paragraph_scripts_with_languages(decided.iter().copied(), false) {
                    if !scripts.contains(&script) {
                        scripts.push(script);
                    }
                }
                self.record(resolve_font_request(theme, &run.style, fallback), &scripts);
            }
            if paragraph_marker(source.paragraph, &source.properties, &mut numbering).is_some()
                && let Some(family) = bullet_font_request(theme, &source.properties)
            {
                self.record(RequestedFontFace { family, ..first }, &paragraph_scripts);
            }
        }
        Ok(())
    }
}

/// The language deciding Han glyphs: the first East Asian one of the source text, the
/// paragraph mark and the paragraph's style default.
fn decide_language<'a>(
    language: Option<&'a str>,
    end_language: Option<&'a str>,
    style_language: Option<&'a str>,
) -> Option<&'a str> {
    [language, end_language, style_language]
        .into_iter()
        .flatten()
        .find(|tag| han_script_for_language(tag).is_some())
}

/// Appends a run's text pieces with the language deciding their Han glyphs.
fn push_language_pieces<'a>(
    out: &mut Vec<(&'a str, Option<&'a str>)>,
    run: &'a ContentRun,
    end_language: Option<&'a str>,
    style_language: Option<&'a str>,
) {
    if run.languages.is_empty() {
        out.push((
            run.text.as_str(),
            decide_language(None, end_language, style_language),
        ));
    }
    for (range, language) in &run.languages {
        out.push((
            run.text.get(range.clone()).unwrap_or(""),
            decide_language(language.as_deref(), end_language, style_language),
        ));
    }
}

/// One language per CJK bucket, or one undecided entry when no language decides Han glyphs.
fn east_asian_languages(
    languages: &mut dyn Iterator<Item = Option<&String>>,
) -> Vec<Option<String>> {
    let mut buckets: [Option<&String>; 4] = [None; 4];
    let mut undecided = false;
    for tag in languages {
        let slot = match tag.and_then(|tag| han_script_for_language(tag)) {
            Some("cjk-jp") => 0,
            Some("cjk-kr") => 1,
            Some("cjk-tc") => 2,
            Some(_) => 3,
            None => {
                undecided = true;
                continue;
            }
        };
        buckets[slot] = buckets[slot].or(tag);
    }
    let mut found: Vec<Option<String>> = buckets
        .iter()
        .flatten()
        .map(|tag| Some((*tag).clone()))
        .collect();
    if undecided || found.is_empty() {
        found.push(None);
    }
    found
}

/// Every live run carries each effective source language: a run's own East Asian language,
/// else its paragraph mark's, else an undecided entry that the paragraph's fallbacks resolve.
fn union_languages(
    sources: &[&crate::pptx_parse::TextParagraph],
    live: &[&str],
) -> Vec<Vec<(std::ops::Range<usize>, Option<String>)>> {
    let languages = east_asian_languages(&mut sources.iter().flat_map(|source| {
        let mark = source
            .end_properties
            .as_ref()
            .and_then(|properties| properties.language.as_ref())
            .filter(|tag| han_script_for_language(tag).is_some());
        source.runs.iter().map(move |run| {
            run.properties
                .language
                .as_ref()
                .filter(|tag| han_script_for_language(tag).is_some())
                .or(mark)
        })
    }));
    let mut out = Vec::with_capacity(live.len());
    for text in live {
        let mut spans = Vec::with_capacity(languages.len());
        for language in &languages {
            spans.push((0..text.len(), language.clone()));
        }
        out.push(spans);
    }
    out
}

/// Whether the live run texts concatenate to exactly the source run texts.
fn same_text(live: &[&str], runs: &[crate::pptx_parse::TextRun]) -> bool {
    let mut next = 0;
    let mut pending: &[u8] = &[];
    for text in live {
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            while pending.is_empty() {
                let Some(run) = runs.get(next) else {
                    return false;
                };
                pending = run.text.as_bytes();
                next += 1;
            }
            let shared = pending.len().min(rest.len());
            if pending[..shared] != rest[..shared] {
                return false;
            }
            pending = &pending[shared..];
            rest = &rest[shared..];
        }
    }
    pending.is_empty()
        && runs[next.min(runs.len())..]
            .iter()
            .all(|run| run.text.is_empty())
}

/// Source languages for each live run of a story paragraph: where the live text still equals
/// its one source paragraph, each run is cut at the source run boundaries; otherwise (edited,
/// joined or new paragraphs) every run carries each East Asian language of its sources.
fn live_run_languages(
    sources: &[&crate::pptx_parse::TextParagraph],
    live: &[&str],
) -> Vec<Vec<(std::ops::Range<usize>, Option<String>)>> {
    let [source] = sources else {
        return union_languages(sources, live);
    };
    if !same_text(live, &source.runs) {
        return union_languages(sources, live);
    }
    let mut index = 0;
    let mut source_start = 0;
    let mut start = 0;
    let mut out = Vec::with_capacity(live.len());
    for text in live {
        let end = start + text.len();
        let mut spans = Vec::new();
        while let Some(run) = source.runs.get(index) {
            let source_end = source_start + run.text.len();
            let from = source_start.max(start);
            let to = source_end.min(end);
            if from < to {
                spans.push((from - start..to - start, run.properties.language.clone()));
            }
            if source_end <= end {
                source_start = source_end;
                index += 1;
            } else {
                break;
            }
        }
        if spans.is_empty() {
            spans.push((0..text.len(), None));
        }
        out.push(spans);
        start = end;
    }
    out
}

struct FontRequestWalker<'a, 'b> {
    scope: TextScope<'a>,
    requests: &'b mut FontRequests,
    shape_count: usize,
    active_drawings: HashSet<&'a str>,
}

impl FontRequestWalker<'_, '_> {
    fn charge_shape(&mut self) -> Result<(), RenderError> {
        self.shape_count += 1;
        if self.shape_count > MAX_RENDER_SHAPES {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_RENDER_SHAPES} shapes"
            )));
        }
        Ok(())
    }

    fn snapshot_shape(&mut self, shape: &ShapeSnapshot, space: Space) -> Result<(), RenderError> {
        self.charge_shape()?;
        if shape.hidden {
            return Ok(());
        }
        let scope = self.scope;
        let nodes @ [original, layout, master] = scope.snapshot_nodes(shape);
        let resolved = resolved_transform_value(shape, original, layout, master);
        let rect = space.map_transform(&resolved);
        if shape.kind == ShapeKind::Group {
            let group = nodes.into_iter().flatten().find_map(node_group_transform);
            let child_space = group
                .map(|transform| space.for_group(rect, transform))
                .unwrap_or(space);
            for child in &shape.children {
                self.snapshot_shape(child, child_space)?;
            }
        } else if shape.kind == ShapeKind::GraphicFrame {
            self.graphic(
                &shape.id,
                shape.graphic.as_ref(),
                &shape.text_stories,
                rect,
                space,
            )?;
        } else if let Some(story) = shape.text_stories.first() {
            let cascade = scope.cascade(nodes, shape.placeholder.as_ref(), false);
            let content = content_from_story(
                story,
                cascade.primary,
                scope.slide_number,
                scope.theme,
                true,
                None,
            );
            self.requests.content(scope.theme, &content, cascade)?;
        }
        Ok(())
    }

    fn parsed_shape(
        &mut self,
        shape: &ShapeNode,
        stable_id: &str,
        space: Space,
    ) -> Result<(), RenderError> {
        self.charge_shape()?;
        if node_base(shape).hidden {
            return Ok(());
        }
        if let ShapeNode::GraphicFrame(frame) = shape {
            return self.graphic(
                stable_id,
                Some(&frame.data),
                &[],
                space.map_transform(&frame.base.transform),
                space,
            );
        }
        self.parsed_non_frame(shape, stable_id, space)
    }

    fn parsed_non_frame(
        &mut self,
        shape: &ShapeNode,
        stable_id: &str,
        space: Space,
    ) -> Result<(), RenderError> {
        if let ShapeNode::Group(group) = shape {
            let rect = space.map_transform(&group.base.transform);
            let child_space = space.for_group(rect, &group.base.transform);
            for (index, child) in group.children.iter().enumerate() {
                self.parsed_shape(child, &format!("{stable_id}:{index}"), child_space)?;
            }
            return Ok(());
        }
        if let Some(body) = node_text(shape) {
            let scope = self.scope;
            let content = content_from_body(stable_id, body, scope.theme, scope.slide_number, None);
            self.requests.content(
                scope.theme,
                &content,
                scope.cascade([Some(shape), None, None], node_placeholder(shape), false),
            )?;
        }
        Ok(())
    }

    fn graphic(
        &mut self,
        shape_id: &str,
        graphic: Option<&GraphicFrameData>,
        stories: &[StorySnapshot],
        rect: PxRect,
        space: Space,
    ) -> Result<(), RenderError> {
        let Some(GraphicFrameData::Diagram {
            drawing_part_path: Some(path),
            ..
        }) = graphic
        else {
            return self.graphic_content(shape_id, graphic, stories);
        };
        if let Some(drawing) = self
            .scope
            .package
            .diagram_drawings
            .iter()
            .find(|drawing| drawing.part_path == *path)
            && self.active_drawings.len() < MAX_DRAWING_DEPTH
            && self.active_drawings.insert(&drawing.part_path)
        {
            let space = drawing_space(drawing, rect, space);
            let mut result = Ok(());
            for (index, child) in drawing.shapes.iter().enumerate() {
                result = self.parsed_shape(child, &format!("{shape_id}:{index}"), space);
                if result.is_err() {
                    break;
                }
            }
            self.active_drawings.remove(path.as_str());
            return result;
        }
        Ok(())
    }

    fn graphic_content(
        &mut self,
        shape_id: &str,
        graphic: Option<&GraphicFrameData>,
        stories: &[StorySnapshot],
    ) -> Result<(), RenderError> {
        let scope = self.scope;
        match graphic {
            Some(GraphicFrameData::Table(table)) => {
                let row_count = table.rows.len();
                let column_count = table.grid.len().max(
                    table
                        .rows
                        .iter()
                        .map(|row| row.cells.len())
                        .max()
                        .unwrap_or_default(),
                );
                if row_count == 0 || column_count == 0 {
                    return Ok(());
                }
                let levels = scope
                    .master
                    .map(|master| scope.package.master_other_style_levels(master))
                    .unwrap_or([false; 9]);
                let text_levels =
                    table_text_levels(scope.master, &levels, &scope.package.presentation);
                let table_style = TableStyleScope::new(scope.package, table);
                let mut story_index = 0;
                for (row_index, row) in table.rows.iter().enumerate() {
                    for (column, cell) in row.cells.iter().enumerate() {
                        let story = stories.get(story_index);
                        story_index += 1;
                        self.charge_shape()?;
                        if cell.merged {
                            continue;
                        }
                        let content = match story {
                            Some(story) => content_from_story(
                                story,
                                Some(&cell.text),
                                scope.slide_number,
                                scope.theme,
                                true,
                                None,
                            ),
                            None => content_from_body(
                                &format!("{shape_id}:table:{row_index}:{column}"),
                                &cell.text,
                                scope.theme,
                                scope.slide_number,
                                None,
                            ),
                        };
                        let style = table_style.cell(
                            TableCellPosition {
                                row: row_index,
                                column,
                                row_count,
                                column_count,
                            },
                            cell,
                            (cell.grid_span as usize).clamp(1, column_count - column),
                            (cell.row_span as usize).clamp(1, row_count - row_index),
                        );
                        let inherited = table_style_text_body(&style, &text_levels);
                        self.requests.content(
                            scope.theme,
                            &content,
                            cell_cascade(&cell.text, &inherited),
                        )?;
                    }
                }
            }
            Some(GraphicFrameData::Chart {
                part_path: Some(path),
                ..
            }) => {
                let theme_path = slide_theme_part(scope.package, scope.master)
                    .map(|part| part.part_path.as_str());
                if let Some(part) = scope.package.charts.iter().find(|part| {
                    part.part_path == *path && part.theme_part_path.as_deref() == theme_path
                }) {
                    let default_font = resolve_theme_font_ref(Some(scope.theme), "+mn-lt");
                    crate::pptx_render::chart::visit_chart_fonts(
                        &part.chart,
                        &default_font,
                        &mut |family, bold, italic, scripts| {
                            self.requests.record(
                                RequestedFontFace {
                                    family: resolve_font_family(scope.theme, family),
                                    bold,
                                    italic,
                                    scripts: Vec::new(),
                                },
                                scripts,
                            );
                        },
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn drawing_space(drawing: &crate::pptx_parse::DiagramDrawing, rect: PxRect, space: Space) -> Space {
    let (scale_x, scale_y) = drawing
        .synthesis_extent
        .filter(|[width, height]| *width > 0 && *height > 0)
        .map(|[width, height]| (rect.w / width as f32, rect.h / height as f32))
        .unwrap_or((space.scale_x, space.scale_y));
    Space {
        origin_x: rect.x,
        origin_y: rect.y,
        scale_x,
        scale_y,
        ..Space::root()
    }
}

struct LayoutBuilder<'a> {
    renderer: &'a SlideRenderer,
    slide_part_paths: &'a [Option<String>],
    package: &'a PptxPackage,
    theme: &'a Theme,
    format_scheme: &'a ThemeFormatScheme,
    theme_part_path: Option<&'a str>,
    master: Option<&'a SlideMaster>,
    master_other_style_levels: Option<[bool; 9]>,
    layout: Option<&'a SlideLayout>,
    parsed_slide: Option<&'a Slide>,
    shape_filter: Option<&'a HashSet<String>>,
    primitives: Vec<Primitive>,
    alt_text: BTreeMap<String, ShapeAltText>,
    alt_scope: AltScope,
    title_shape: Option<String>,
    hit_regions: Vec<HitRegion>,
    autofit: HashMap<String, TextAutofit>,
    substitutions: SubstitutionLog,
    shape_count: usize,
    active_drawings: HashSet<&'a str>,
    line_count: usize,
    chart_budget: usize,
    link_budget: LinkBudget<'a>,
    metafile_budget: usize,
    metafile_bytes: usize,
    metafiles: HashMap<&'a str, Option<Arc<MetafileDrawing>>>,
    /// Package media keyed by part path, built on first picture lookup so
    /// per-shape work stays independent of the deck's part count.
    media_parts: Option<HashMap<&'a str, &'a MediaPart>>,
    /// Package charts keyed by (part path, theme part path); same rationale.
    chart_parts: Option<HashMap<(&'a str, Option<&'a str>), &'a ChartPart>>,
    /// The number a `slidenum` field resolves to on this slide.
    slide_number: i64,
    slide_width: f32,
    slide_height: f32,
    background_paint: Option<Paint>,
    background_picture: Option<PictureFill>,
    hatch_shape_count: usize,
    hatch_commands_left: usize,
}

impl<'a> LayoutBuilder<'a> {
    fn link_scope<'b>(&'b self, part: Option<&'b str>) -> Option<TextLinkScope<'a, 'b>> {
        part.map(|part| TextLinkScope {
            package: self.package,
            slides: self.slide_part_paths,
            part,
            budget: &self.link_budget,
        })
    }

    fn text_scope(&self) -> TextScope<'a> {
        TextScope {
            package: self.package,
            theme: self.theme,
            parsed_slide: self.parsed_slide,
            layout: self.layout,
            master: self.master,
            slide_number: self.slide_number,
        }
    }

    fn resolved_effects(&self, nodes: &[Option<&ShapeNode>]) -> Option<ShapeEffects> {
        nodes
            .iter()
            .flatten()
            .find_map(|node| node_effects(node))
            .cloned()
            .or_else(|| {
                let reference = nodes
                    .iter()
                    .flatten()
                    .find_map(|node| node_style(node)?.effect.as_ref())?;
                style_effects(self.format_scheme, reference, self.theme)
            })
    }

    fn resolved_fill(&self, nodes: &[Option<&ShapeNode>]) -> Option<ShapeFill> {
        nodes
            .iter()
            .flatten()
            .find_map(|node| {
                if node_style(node).is_some_and(|style| style.fill_disabled) {
                    Some(ShapeFill::named("none"))
                } else {
                    node_fill(node).cloned()
                }
            })
            .or_else(|| {
                let reference = nodes
                    .iter()
                    .flatten()
                    .find_map(|node| node_style(node)?.fill.as_ref())?;
                Some(style_fill(self.format_scheme, reference, self.theme))
            })
    }

    fn resolved_outline(&self, nodes: &[Option<&ShapeNode>]) -> Option<ShapeOutline> {
        let mut outline = nodes.iter().flatten().find_map(|node| {
            let reference = node_style(node)?.line.as_ref()?;
            Some(style_outline(self.format_scheme, reference, self.theme).unwrap_or_default())
        });
        for node in nodes.iter().rev().flatten() {
            if node_style(node).is_some_and(|style| style.line_disabled) {
                outline = Some(ShapeOutline::default());
            }
            if let Some(direct) = node_outline(node) {
                outline = Some(merge_outline(direct, outline.as_ref()));
            }
        }
        outline
    }

    fn charge_shape(&mut self) -> Result<(), RenderError> {
        self.shape_count += 1;
        if self.shape_count > MAX_RENDER_SHAPES {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_RENDER_SHAPES} shapes"
            )));
        }
        Ok(())
    }

    /// Records a shape's alternative text and returns the scope its children
    /// inherit if it is a group.
    fn note_alt_text(
        &mut self,
        id: &str,
        title: Option<&str>,
        description: Option<&str>,
        decorative: bool,
    ) -> AltScope {
        let text = |value: Option<&str>| {
            value
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        let entry = ShapeAltText {
            title: text(title),
            description: text(description),
            decorative: decorative || self.alt_scope.decorative,
            group: self.alt_scope.group.clone(),
            primitive: None,
        };
        let described = entry.title.is_some() || entry.description.is_some();
        let scope = AltScope {
            group: if described {
                Some(id.to_owned())
            } else {
                entry.group.clone()
            },
            decorative: entry.decorative,
        };
        if entry != ShapeAltText::default() {
            self.alt_text.insert(id.to_owned(), entry);
        }
        scope
    }

    fn render_snapshot_shape(
        &mut self,
        shape: &ShapeSnapshot,
        space: Space,
    ) -> Result<(), RenderError> {
        if self
            .shape_filter
            .is_some_and(|shape_ids| !shape_ids.contains(&shape.id))
        {
            return Ok(());
        }
        self.charge_shape()?;
        if shape.hidden {
            return Ok(());
        }
        let nodes = self.text_scope().snapshot_nodes(shape);
        // A session stored before shapes carried alternative text still has its source.
        let source = nodes[0].map(node_base);
        let alt_scope = self.note_alt_text(
            &shape.id,
            shape
                .title
                .as_deref()
                .or(source.and_then(|base| base.title.as_deref())),
            shape
                .description
                .as_deref()
                .or(source.and_then(|base| base.description.as_deref())),
            shape.decorative || source.is_some_and(|base| base.decorative),
        );
        let title = shape
            .placeholder
            .as_ref()
            .and_then(|placeholder| placeholder.placeholder_type.as_deref())
            .is_some_and(|kind| matches!(kind, "title" | "ctrTitle"));
        if title && self.title_shape.is_none() {
            self.title_shape = Some(shape.id.clone());
        }
        let outer = std::mem::replace(&mut self.alt_scope, alt_scope);
        let rendered = self.render_visible_snapshot_shape(shape, space, nodes);
        self.alt_scope = outer;
        rendered
    }

    fn render_visible_snapshot_shape(
        &mut self,
        shape: &ShapeSnapshot,
        space: Space,
        [original, layout_node, master_node]: [Option<&'a ShapeNode>; 3],
    ) -> Result<(), RenderError> {
        let text_scope = self.text_scope();
        let resolved = resolved_transform_value(shape, original, layout_node, master_node);
        let rect = space.map_transform(&resolved);
        if shape.kind == ShapeKind::Group {
            let group_transform = original
                .and_then(node_group_transform)
                .or_else(|| layout_node.and_then(node_group_transform))
                .or_else(|| master_node.and_then(node_group_transform));
            let child_space = space.for_rendered_group(rect, &resolved, group_transform);
            for child in &shape.children {
                self.render_snapshot_shape(child, child_space)?;
            }
            return Ok(());
        }
        let stable_id = shape.id.clone();
        let inherited_geometry = if shape.placeholder.is_some()
            && matches!(original, Some(ShapeNode::Shape(source))
                if !source.has_preset_geometry && source.geometry != "custom")
        {
            [layout_node, master_node]
                .into_iter()
                .flatten()
                .find(|node| {
                    matches!(node, ShapeNode::Shape(source)
                        if source.has_preset_geometry || source.geometry == "custom")
                })
        } else {
            None
        };
        let (geometry, adjust_values) = match inherited_geometry {
            Some(ShapeNode::Shape(source)) => (&source.geometry, &source.adjust_values),
            _ => (&shape.geometry, &shape.adjust_values),
        };
        let (rect, transform) = space.place_shape(rect, &resolved);
        let mut bent_connector = None;
        if self.shape_filter.is_none() {
            let inherited = [original, layout_node, master_node];
            let inherited_fill = self.resolved_fill(&inherited);
            let inherited_outline = self.resolved_outline(&inherited);
            let effective_fill = shape.fill.as_ref().or(inherited_fill.as_ref());
            let picture = effective_fill
                .filter(|fill| fill.fill_type == PICTURE_FILL)
                .and_then(|_| picture_fill(&inherited));
            let use_bg_fill = shape.kind == ShapeKind::Shape && node_use_bg_fill(original);
            let pattern = if shape.fill.is_none() && !use_bg_fill {
                PatternPaint::resolve(original.and_then(node_fill), self.theme)
            } else {
                None
            };
            let background_picture = use_bg_fill
                .then(|| self.background_picture.clone())
                .flatten();
            let picture = if use_bg_fill {
                background_picture.as_ref()
            } else {
                picture
            };
            let fill = if use_bg_fill {
                self.background_paint.clone()
            } else {
                effective_fill.and_then(|fill| paint(fill, self.theme))
            };
            let outline = if shape.outline.as_ref() == original.and_then(node_outline) {
                inherited_outline
            } else {
                shape
                    .outline
                    .as_ref()
                    .map(|edited| {
                        if *edited == ShapeOutline::default() {
                            edited.clone()
                        } else {
                            merge_outline(edited, inherited_outline.as_ref())
                        }
                    })
                    .or(inherited_outline)
            }
            .and_then(|outline| stroke(&outline, self.theme));
            let node_effects = self.resolved_effects(&[original, layout_node, master_node]);
            let paints_shadow = match shape.kind {
                ShapeKind::Shape => fill.is_some() || outline.is_some() || picture.is_some(),
                ShapeKind::Picture => true,
                ShapeKind::GraphicFrame | ShapeKind::Group => false,
            };
            let shadow = node_effects
                .as_ref()
                .filter(|_| paints_shadow || pattern.is_some())
                .and_then(|effects| {
                    shadow(
                        effects,
                        self.theme,
                        space,
                        rect,
                        transform.rotation_deg,
                        transform.flip_h,
                        transform.flip_v,
                    )
                });
            match shape.kind {
                ShapeKind::Shape => {
                    let pattern_shadow = pattern.as_ref().and(shadow.as_ref()).cloned();
                    let paths = custom_paths(inherited_geometry.or(original));
                    let (path, mut geometry_fallback) = geometry_path_with_fallback(
                        geometry,
                        adjust_values,
                        f64::from(rect.w) / f64::from(rect.h),
                    );
                    if geometry == "custom" && !paths.is_empty() {
                        geometry_fallback = false;
                    }
                    let primitive = Primitive::Shape {
                        clip: None,
                        even_odd: false,
                        object_id: shape.source_id,
                        shape_id: Some(stable_id.clone()),
                        name: shape.name.clone(),
                        x: rect.x,
                        y: rect.y,
                        w: rect.w,
                        h: rect.h,
                        geometry: geometry.clone(),
                        path,
                        geometry_fallback,
                        adjust_values: adjust_values
                            .iter()
                            .map(|(name, value)| (name.clone(), *value as f32))
                            .collect(),
                        fill,
                        stroke: outline,
                        shadow: shadow.filter(|_| paints_shadow),
                        transform,
                    };
                    let start = self.primitives.len();
                    if let Some(pattern) = pattern {
                        self.push_pattern_shape(primitive, paths, pattern, pattern_shadow)?;
                    } else if use_bg_fill {
                        self.push_background_shape(primitive, paths, picture)?;
                    } else {
                        self.push_shape(primitive, paths, picture)?;
                    }
                    bent_connector = self.primitives[start..]
                        .iter()
                        .rev()
                        .find_map(BentConnectorHit::from_primitive);
                }
                ShapeKind::Picture => {
                    let source = picture_source(original);
                    let asset_id = picture_asset_id(shape);
                    self.render_picture(
                        shape.source_id,
                        &stable_id,
                        &shape.name,
                        rect,
                        transform,
                        asset_id.as_deref(),
                        &shape.blip_effects,
                        source.map(|picture| &picture.crop),
                        source
                            .map(|picture| picture_mask(picture, rect))
                            .unwrap_or_default(),
                        outline,
                        shadow,
                    );
                }
                ShapeKind::GraphicFrame => {
                    self.render_graphic_frame(
                        shape.source_id,
                        &stable_id,
                        &shape.name,
                        rect,
                        transform,
                        space,
                        shape.graphic.as_ref(),
                        &shape.text_stories,
                        self.parsed_slide.map(|slide| slide.part_path.as_str()),
                    )?;
                }
                ShapeKind::Group => unreachable!(),
            }
        }
        let mut body_cascade = text_scope.cascade(
            [original, layout_node, master_node],
            shape.placeholder.as_ref(),
            false,
        );
        if shape.source_id == 0 {
            body_cascade.autofit_override = shape.autofit.map(|mode| match mode {
                crate::pptx_edit::TextAutofitMode::Normal => TextAutofit::Normal {
                    font_scale: None,
                    line_space_reduction: None,
                },
                crate::pptx_edit::TextAutofitMode::None => TextAutofit::None,
            });
            body_cascade.insets_override = shape.text_insets;
        }
        let text = match shape.kind {
            ShapeKind::GraphicFrame => None,
            ShapeKind::Shape | ShapeKind::Picture | ShapeKind::Group => {
                shape.text_stories.first().map(|story| {
                    let mut content = content_from_story(
                        story,
                        body_cascade.primary,
                        self.slide_number,
                        self.theme,
                        false,
                        self.link_scope(self.parsed_slide.map(|slide| slide.part_path.as_str())),
                    );
                    content.refit_autofit =
                        matches!(body_cascade.autofit(), Some(TextAutofit::Normal { .. }))
                            && body_cascade
                                .primary
                                .map_or(body_cascade.autofit_override.is_some(), |body| {
                                    self.renderer.story_edited(story, body, self.theme)
                                });
                    content
                })
            }
        };
        let text_hit = if let Some(content) = text {
            self.render_text_box(
                shape.source_id,
                &stable_id,
                rect,
                transform,
                space,
                if shape.placeholder.is_some() && shape.kind == ShapeKind::Shape {
                    preset_text_inset(geometry, adjust_values.get("adj").copied(), rect.w, rect.h)
                        .unwrap_or_default()
                } else {
                    geometry_text_inset(original, rect)
                },
                content,
                body_cascade,
            )?
        } else {
            None
        };
        if self.shape_filter.is_none() {
            self.hit_regions.push(HitRegion {
                shape_id: stable_id,
                rect,
                hit_rect: rect_covering_text(rect, text_hit.as_ref()),
                transform,
                bent_connector,
                text: text_hit,
            });
        }
        Ok(())
    }

    fn render_parsed_shape(
        &mut self,
        shape: &ShapeNode,
        stable_id: &str,
        space: Space,
        fit_text: bool,
        source_part: &str,
    ) -> Result<(), RenderError> {
        self.charge_shape()?;
        if node_base(shape).hidden {
            return Ok(());
        }
        let alt_scope = {
            let base = node_base(shape);
            self.note_alt_text(
                stable_id,
                base.title.as_deref(),
                base.description.as_deref(),
                base.decorative,
            )
        };
        let outer = std::mem::replace(&mut self.alt_scope, alt_scope);
        let rendered = if let ShapeNode::GraphicFrame(frame) = shape {
            self.render_parsed_frame(frame, stable_id, space, source_part)
        } else {
            self.render_visible_parsed_shape(shape, stable_id, space, fit_text, source_part)
        };
        self.alt_scope = outer;
        rendered
    }

    fn render_parsed_frame(
        &mut self,
        frame: &crate::pptx_parse::GraphicFrame,
        stable_id: &str,
        space: Space,
        source_part: &str,
    ) -> Result<(), RenderError> {
        let mut transform = frame.base.transform.clone();
        transform.width = frame.laid_out_width();
        let rect = space.map_transform(&transform);
        let (rect, transform) = space.place_shape(rect, &transform);
        self.render_graphic_frame(
            frame.base.id,
            stable_id,
            &frame.base.name,
            rect,
            transform,
            space,
            Some(&frame.data),
            &[],
            Some(source_part),
        )?;
        self.hit_regions.push(HitRegion {
            shape_id: stable_id.to_owned(),
            rect,
            hit_rect: rect_covering_text(rect, None),
            transform,
            bent_connector: None,
            text: None,
        });
        Ok(())
    }

    fn render_visible_parsed_shape(
        &mut self,
        shape: &ShapeNode,
        stable_id: &str,
        space: Space,
        fit_text: bool,
        source_part: &str,
    ) -> Result<(), RenderError> {
        if let ShapeNode::Group(group) = shape {
            let frame = &group.base.transform;
            let rect = space.map_transform(frame);
            let child_space = space.for_rendered_group(rect, frame, Some(frame));
            for (index, child) in group.children.iter().enumerate() {
                self.render_parsed_shape(
                    child,
                    &format!("{stable_id}:{index}"),
                    child_space,
                    fit_text,
                    source_part,
                )?;
            }
            return Ok(());
        }
        let base = node_base(shape);
        let frame = &base.transform;
        let rect = space.map_transform(frame);
        let (rect, transform) = space.place_shape(rect, frame);
        let mut bent_connector = None;
        match shape {
            ShapeNode::Shape(value) => {
                let resolved_fill = self.resolved_fill(&[Some(shape)]);
                let use_bg_fill = value.use_bg_fill;
                let pattern = if use_bg_fill {
                    None
                } else {
                    PatternPaint::resolve(value.fill.as_ref(), self.theme)
                };
                let background_picture = use_bg_fill
                    .then(|| self.background_picture.clone())
                    .flatten();
                let fill = if use_bg_fill {
                    self.background_paint.clone()
                } else {
                    resolved_fill
                        .as_ref()
                        .and_then(|fill| paint(fill, self.theme))
                };
                let outline = self
                    .resolved_outline(&[Some(shape)])
                    .and_then(|outline| stroke(&outline, self.theme));
                let picture = if use_bg_fill {
                    background_picture.as_ref()
                } else {
                    resolved_fill
                        .as_ref()
                        .filter(|fill| fill.fill_type == PICTURE_FILL)
                        .and(value.picture_fill.as_deref())
                };
                let resolved_effects = self.resolved_effects(&[Some(shape)]);
                let paints_shadow = fill.is_some() || outline.is_some() || picture.is_some();
                let shadow = resolved_effects
                    .as_ref()
                    .filter(|_| paints_shadow || pattern.is_some())
                    .and_then(|effects| {
                        shadow(
                            effects,
                            self.theme,
                            space,
                            rect,
                            transform.rotation_deg,
                            transform.flip_h,
                            transform.flip_v,
                        )
                    });
                let pattern_shadow = pattern.as_ref().and(shadow.as_ref()).cloned();
                let (path, mut geometry_fallback) = geometry_path_with_fallback(
                    &value.geometry,
                    &value.adjust_values,
                    f64::from(rect.w) / f64::from(rect.h),
                );
                if value.geometry == "custom" && !value.paths.is_empty() {
                    geometry_fallback = false;
                }
                let primitive = Primitive::Shape {
                    clip: None,
                    even_odd: false,
                    object_id: base.id,
                    shape_id: Some(stable_id.to_owned()),
                    name: base.name.clone(),
                    x: rect.x,
                    y: rect.y,
                    w: rect.w,
                    h: rect.h,
                    geometry: value.geometry.clone(),
                    path,
                    geometry_fallback,
                    adjust_values: value
                        .adjust_values
                        .iter()
                        .map(|(name, value)| (name.clone(), *value as f32))
                        .collect(),
                    fill,
                    stroke: outline,
                    shadow: shadow.filter(|_| paints_shadow),
                    transform,
                };
                let start = self.primitives.len();
                if let Some(pattern) = pattern {
                    self.push_pattern_shape(primitive, &value.paths, pattern, pattern_shadow)?;
                } else if use_bg_fill {
                    self.push_background_shape(primitive, &value.paths, picture)?;
                } else {
                    self.push_shape(primitive, &value.paths, picture)?;
                }
                bent_connector = self.primitives[start..]
                    .iter()
                    .rev()
                    .find_map(BentConnectorHit::from_primitive);
            }
            ShapeNode::Picture(value) => {
                let outline = self
                    .resolved_outline(&[Some(shape)])
                    .and_then(|outline| stroke(&outline, self.theme));
                self.render_picture(
                    base.id,
                    stable_id,
                    &base.name,
                    rect,
                    transform,
                    value.media_part_path.as_deref(),
                    &value.effects,
                    Some(&value.crop),
                    picture_mask(value, rect),
                    outline,
                    self.resolved_effects(&[Some(shape)])
                        .as_ref()
                        .and_then(|effects| {
                            shadow(
                                effects,
                                self.theme,
                                space,
                                rect,
                                transform.rotation_deg,
                                transform.flip_h,
                                transform.flip_v,
                            )
                        }),
                );
            }
            ShapeNode::GraphicFrame(_) | ShapeNode::Group(_) => unreachable!(),
        }
        let text_hit = if let Some(body) = node_text(shape) {
            let content = content_from_body(
                stable_id,
                body,
                self.theme,
                self.slide_number,
                self.link_scope(Some(source_part)),
            );
            self.render_text_box(
                base.id,
                stable_id,
                rect,
                transform,
                space,
                geometry_text_inset(Some(shape), rect),
                content,
                BodyCascade {
                    fit_to_box: fit_text,
                    autofit_override: None,
                    insets_override: None,
                    primary: Some(body),
                    layout: None,
                    master: None,
                    master_slide: self.master,
                    default_style: &self.package.presentation.default_text_style,
                    default_paragraph: self.package.presentation.default_text_paragraph.as_deref(),
                    placeholder: base.placeholder.as_ref(),
                    has_custom_prompt: false,
                    style_color: shape_style_color(Some(shape)),
                },
            )?
        } else {
            None
        };
        self.hit_regions.push(HitRegion {
            shape_id: stable_id.to_owned(),
            rect,
            hit_rect: rect_covering_text(rect, text_hit.as_ref()),
            transform,
            bent_connector,
            text: text_hit,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn render_picture(
        &mut self,
        object_id: u32,
        shape_id: &str,
        name: &str,
        rect: PxRect,
        transform: Transform,
        media_part_path: Option<&str>,
        effects: &[BlipEffect],
        crop: Option<&PictureCrop>,
        mut mask: PictureMask,
        mut outline: Option<Stroke>,
        shadow: Option<Shadow>,
    ) {
        let separate_outline = mask.outline_path.is_some();
        let first = self.primitives.len();
        let metafile = !mask.empty
            && effects.is_empty()
            && self.push_metafile(
                object_id,
                name,
                rect,
                transform,
                media_part_path,
                crop,
                &mask,
            );
        if self.primitives.len() > first {
            self.alt_text
                .entry(shape_id.to_owned())
                .or_default()
                .primitive = u32::try_from(first).ok();
        }
        if !mask.empty && !metafile {
            let (crop, destination) = crop
                .map(image_crop)
                .unwrap_or_default()
                .placement(rect.x, rect.y, rect.w, rect.h);
            self.primitives.push(Primitive::Image {
                object_id,
                shape_id: Some(shape_id.to_owned()),
                name: name.to_owned(),
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                asset_id: media_part_path.map(str::to_owned),
                effects: image_effects(effects, self.theme),
                crop,
                destination,
                tile: None,
                path: mask.path.take(),
                geometry_fallback: mask.geometry_fallback,
                stroke: if separate_outline {
                    None
                } else {
                    outline.take()
                },
                shadow,
                transform,
            });
        }
        if (metafile || separate_outline)
            && let Some(outline) = outline
        {
            let path = mask
                .outline_path
                .or(mask.path)
                .unwrap_or_else(|| geometry_path("rect", &BTreeMap::new(), 1.0));
            if path.is_empty() {
                return;
            }
            self.primitives.push(Primitive::Shape {
                clip: None,
                even_odd: false,
                object_id,
                shape_id: Some(shape_id.to_owned()),
                name: name.to_owned(),
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                geometry: if separate_outline { "custom" } else { "rect" }.to_owned(),
                path,
                geometry_fallback: mask.geometry_fallback,
                adjust_values: BTreeMap::new(),
                fill: None,
                stroke: Some(outline),
                shadow: None,
                transform,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_metafile(
        &mut self,
        object_id: u32,
        name: &str,
        rect: PxRect,
        transform: Transform,
        media_part_path: Option<&str>,
        crop: Option<&PictureCrop>,
        mask: &PictureMask,
    ) -> bool {
        if self.metafile_budget == 0 {
            return false;
        }
        let Some(drawing) = self.metafile(media_part_path) else {
            return false;
        };
        if drawing.ops.len() > self.metafile_budget {
            return false;
        }
        self.metafile_budget -= drawing.ops.len();
        let Some(crop) = source_rect(crop) else {
            return true;
        };
        let masked = mask.path.is_some();
        let clip = mask
            .path
            .clone()
            .unwrap_or_else(|| geometry_path("rect", &BTreeMap::new(), 1.0));
        for mut op in drawing.ops.iter().cloned() {
            place_in_source_rect(&mut op.path, crop);
            // one clip per primitive, so a picture mask and the metafile's own
            // clip cannot both be carried: draw under the mask only where the
            // metafile clip would remove nothing, and drop the op otherwise
            // rather than paint what either region hides.
            let op_clip = match (op.clip, masked) {
                (Some(rect), false) => match metafile_clip_path(rect, crop) {
                    Some(path) => path,
                    None => continue,
                },
                (Some(rect), true) => match clipped_away(&op.path, rect, crop) {
                    true => continue,
                    false => clip.clone(),
                },
                (None, _) => clip.clone(),
            };
            if !exav_office_base::shim::guard::memory(
                (op.path.len() as u64 + op_clip.len() as u64) * 56,
            ) {
                break;
            }
            self.primitives.push(Primitive::Shape {
                clip: Some(op_clip),
                even_odd: op.even_odd,
                object_id,
                shape_id: None,
                name: name.to_owned(),
                x: rect.x,
                y: rect.y,
                w: rect.w,
                h: rect.h,
                geometry: "custom".to_owned(),
                path: op.path,
                geometry_fallback: mask.geometry_fallback,
                adjust_values: BTreeMap::new(),
                fill: op.fill.map(|color| Paint::Solid { color }),
                stroke: op.stroke.map(|stroke| Stroke {
                    join: None,
                    color: stroke.color,
                    paint: None,
                    width: ((stroke.width * crop.2 * f64::from(rect.w)) as f32).max(1.0),
                    dashed: false,
                    dash_style: None,
                    head_end: None,
                    tail_end: None,
                }),
                shadow: None,
                transform,
            });
        }
        true
    }

    fn media_part(&mut self, part_path: &str) -> Option<&'a MediaPart> {
        self.media_parts
            .get_or_insert_with(|| {
                let mut index = HashMap::new();
                for part in &self.package.media {
                    index.entry(part.part_path.as_str()).or_insert(part);
                }
                index
            })
            .get(part_path)
            .copied()
    }

    fn metafile(&mut self, media_part_path: Option<&str>) -> Option<Arc<MetafileDrawing>> {
        let part_path = media_part_path?;
        if let Some(drawing) = self.metafiles.get(part_path) {
            return drawing.clone();
        }
        let part = self.media_part(part_path)?;
        if !is_metafile(&part.bytes) || part.bytes.len() > self.metafile_bytes {
            self.metafiles.insert(part.part_path.as_str(), None);
            return None;
        }
        self.metafile_bytes -= part.bytes.len();
        let drawing = decode_metafile(&part.bytes).map(Arc::new);
        self.metafiles
            .insert(part.part_path.as_str(), drawing.clone());
        drawing
    }

    fn push_shape(
        &mut self,
        primitive: Primitive,
        paths: &[CustomGeometryPath],
        picture: Option<&PictureFill>,
    ) -> Result<bool, RenderError> {
        if paths.is_empty()
            || !matches!(&primitive, Primitive::Shape { geometry, .. } if geometry == "custom")
        {
            let parts = crate::pptx_render::geometry::preset_primitives(primitive);
            let single_filled_part = matches!(parts.as_slice(), [(_, true)]);
            for (index, (primitive, has_fill)) in parts.into_iter().enumerate() {
                if index > 0 {
                    self.charge_shape()?;
                }
                let picture = picture.filter(|_| has_fill);
                let dpi = picture
                    .and_then(|fill| fill.media_part_path.as_deref())
                    .and_then(|path| self.media_part(path))
                    .and_then(|part| image_dpi(&part.bytes));
                self.primitives
                    .push(picture_filled(primitive, picture, dpi, self.theme));
            }
            return Ok(single_filled_part);
        }
        for (index, custom) in paths.iter().enumerate() {
            if index > 0 {
                self.charge_shape()?;
            }
            let mut primitive = primitive.clone();
            if let Primitive::Shape {
                path,
                fill,
                stroke,
                shadow,
                ..
            } = &mut primitive
            {
                *path = custom.commands.clone();
                if custom.no_fill {
                    *fill = None;
                }
                if custom.no_stroke {
                    *stroke = None;
                }
                if fill.is_none() && stroke.is_none() {
                    *shadow = None;
                }
            }
            let picture = picture.filter(|_| !custom.no_fill);
            let dpi = picture
                .and_then(|fill| fill.media_part_path.as_deref())
                .and_then(|path| self.media_part(path))
                .and_then(|part| image_dpi(&part.bytes));
            self.primitives
                .push(picture_filled(primitive, picture, dpi, self.theme));
        }
        Ok(matches!(paths, [path] if !path.no_fill))
    }

    fn push_background_shape(
        &mut self,
        primitive: Primitive,
        paths: &[CustomGeometryPath],
        picture: Option<&PictureFill>,
    ) -> Result<(), RenderError> {
        let start = self.primitives.len();
        self.push_shape(primitive, paths, None)?;
        let parts = self.primitives.split_off(start);
        let picture = picture.filter(|fill| fill.media_part_path.is_some());
        let dpi = picture
            .and_then(|fill| fill.media_part_path.as_deref())
            .and_then(|path| self.media_part(path))
            .and_then(|part| image_dpi(&part.bytes));
        for mut part in parts {
            if self.slide_width > 0.0
                && self.slide_height > 0.0
                && matches!(&part, Primitive::Shape { fill, shadow, .. } if fill.is_some() || shadow.is_some())
            {
                self.charge_shape()?;
                let slide = self.slide_background_primitive(part.clone(), picture, dpi);
                self.primitives.push(slide);
            }
            if let Primitive::Shape { fill, shadow, .. } = &mut part {
                *fill = None;
                *shadow = None;
            }
            self.primitives.push(part);
        }
        Ok(())
    }

    fn push_pattern_shape(
        &mut self,
        base: Primitive,
        paths: &[CustomGeometryPath],
        pattern: PatternPaint,
        pattern_shadow: Option<Shadow>,
    ) -> Result<(), RenderError> {
        if !self.push_shape(base, paths, None)? {
            return Ok(());
        }
        let Some(Primitive::Shape {
            geometry,
            geometry_fallback: false,
            path,
            fill,
            shadow,
            stroke,
            ..
        }) = self.primitives.last_mut()
        else {
            return Ok(());
        };
        if matches!(geometry.as_str(), "line" | "lineInv")
            || ["straightConnector", "bentConnector", "curvedConnector"]
                .into_iter()
                .any(|prefix| geometry.starts_with(prefix))
            || !pattern::is_closed(path)
        {
            return Ok(());
        }
        *fill = Some(pattern.background);
        *shadow = pattern_shadow;
        if let Some(hatch) = pattern.hatch {
            let stroke = stroke.take();
            let ground = self.primitives.pop().expect("single shape part");
            let outline = stroke.map(|stroke| {
                let mut part = ground.clone();
                if let Primitive::Shape {
                    fill,
                    shadow,
                    stroke: outline,
                    ..
                } = &mut part
                {
                    *fill = None;
                    *shadow = None;
                    *outline = Some(stroke);
                }
                part
            });
            self.push_hatched_fill(ground, &hatch);
            self.primitives.extend(outline);
        }
        Ok(())
    }

    fn push_hatched_fill(&mut self, base: Primitive, hatch: &Hatch) {
        let overlay = (self.shape_count + self.hatch_shape_count < MAX_RENDER_SHAPES)
            .then(|| {
                hatch.primitive(
                    &base,
                    self.slide_width,
                    self.slide_height,
                    &mut self.hatch_commands_left,
                )
            })
            .flatten();
        self.primitives.push(base);
        if let Some(overlay) = overlay {
            self.hatch_shape_count += 1;
            self.primitives.push(overlay);
        }
    }

    fn slide_background_primitive(
        &self,
        primitive: Primitive,
        picture: Option<&PictureFill>,
        dpi: Option<f32>,
    ) -> Primitive {
        let Primitive::Shape {
            object_id,
            name,
            geometry,
            path,
            geometry_fallback,
            adjust_values,
            fill,
            stroke,
            shadow,
            even_odd,
            x,
            y,
            w,
            h,
            transform,
            ..
        } = primitive
        else {
            return primitive;
        };
        let placement = Affine::for_shape(PxRect { x, y, w, h }, transform);
        let shadow = shadow.map(|mut shadow| {
            if shadow.paths.is_empty() {
                shadow.paths.push(crate::pptx_render::ShadowPath {
                    path: path.clone(),
                    fill: fill.is_some(),
                    stroke,
                });
            }
            for part in &mut shadow.paths {
                part.path = slide_background_path(
                    &part.path,
                    placement,
                    self.slide_width,
                    self.slide_height,
                );
            }
            shadow
        });
        let path = slide_background_path(&path, placement, self.slide_width, self.slide_height);
        if let Some(picture) = picture.filter(|_| fill.is_some()) {
            let tile = picture_fill_tile(picture, dpi);
            let (crop, destination) =
                picture_fill_crop(picture).placement(0.0, 0.0, self.slide_width, self.slide_height);
            let destination = if tile.is_some() { None } else { destination };
            return Primitive::Image {
                object_id,
                shape_id: None,
                name,
                x: 0.0,
                y: 0.0,
                w: self.slide_width,
                h: self.slide_height,
                asset_id: picture.media_part_path.clone(),
                effects: Vec::new(),
                crop,
                destination,
                tile,
                path: Some(path),
                geometry_fallback,
                stroke: None,
                shadow,
                transform: Transform::default(),
            };
        }
        Primitive::Shape {
            clip: None,
            even_odd,
            object_id,
            shape_id: None,
            name,
            x: 0.0,
            y: 0.0,
            w: self.slide_width,
            h: self.slide_height,
            geometry,
            path,
            geometry_fallback,
            adjust_values,
            fill,
            stroke: None,
            shadow,
            transform: Transform::default(),
        }
    }

    /// Plots a chart or table frame, or keeps the placeholder for graphics
    /// that carry no drawable data.
    #[allow(clippy::too_many_arguments)]
    fn render_graphic_frame(
        &mut self,
        object_id: u32,
        shape_id: &str,
        name: &str,
        rect: PxRect,
        transform: Transform,
        frame_space: Space,
        graphic: Option<&GraphicFrameData>,
        stories: &[StorySnapshot],
        source_part: Option<&str>,
    ) -> Result<(), RenderError> {
        if let Some(GraphicFrameData::Diagram {
            drawing_part_path: Some(part_path),
            ..
        }) = graphic
            && let Some(drawing) = self
                .package
                .diagram_drawings
                .iter()
                .find(|drawing| drawing.part_path == *part_path)
            && self.active_drawings.len() < MAX_DRAWING_DEPTH
            && self.active_drawings.insert(&drawing.part_path)
        {
            let space = drawing_space(drawing, rect, frame_space)
                .with_orientation_about(rect, frame_space.orientation);
            let mut result = Ok(());
            for (index, shape) in drawing.shapes.iter().enumerate() {
                result = self.render_parsed_shape(
                    shape,
                    &format!("{shape_id}:{index}"),
                    space,
                    drawing.synthesis_extent.is_some(),
                    part_path,
                );
                if result.is_err() {
                    break;
                }
            }
            self.active_drawings.remove(part_path.as_str());
            return result;
        }
        self.render_graphic_content(
            object_id,
            shape_id,
            name,
            rect,
            transform,
            frame_space,
            graphic,
            stories,
            source_part,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn render_graphic_content(
        &mut self,
        object_id: u32,
        shape_id: &str,
        name: &str,
        rect: PxRect,
        transform: Transform,
        frame_space: Space,
        graphic: Option<&GraphicFrameData>,
        stories: &[StorySnapshot],
        source_part: Option<&str>,
    ) -> Result<(), RenderError> {
        if let Some(space) = self.chart_space(graphic) {
            let frame = ChartFrame {
                object_id,
                shape_id: Some(shape_id),
                name,
                rect: PlotRect {
                    x: f64::from(rect.x),
                    y: f64::from(rect.y),
                    w: f64::from(rect.w),
                    h: f64::from(rect.h),
                },
                transform,
            };
            let (renderer, theme) = (self.renderer, self.theme);
            let default_font = resolve_theme_font_ref(Some(theme), "+mn-lt");
            self.substitutions.enter_shape(shape_id);
            let substitutions = &mut self.substitutions;
            let chart = chart_primitive(
                frame,
                space,
                &default_font,
                self.chart_budget,
                &mut |text| chart_text_primitive(renderer, theme, shape_id, text, substitutions),
            )?;
            if let Primitive::Chart { primitives, .. } = &chart {
                self.chart_budget -= primitives.len();
            }
            self.primitives.push(chart);
            return Ok(());
        }
        if let Some(GraphicFrameData::Unknown {
            picture: Some(picture),
            ..
        }) = graphic
        {
            let outline = picture
                .outline
                .as_ref()
                .and_then(|outline| stroke(outline, self.theme));
            self.render_picture(
                object_id,
                shape_id,
                name,
                rect,
                transform,
                picture.media_part_path.as_deref(),
                &picture.effects,
                Some(&picture.crop),
                picture_mask(picture, rect),
                outline,
                picture.shape_effects.as_ref().and_then(|effects| {
                    shadow(
                        effects,
                        self.theme,
                        frame_space,
                        rect,
                        transform.rotation_deg,
                        transform.flip_h,
                        transform.flip_v,
                    )
                }),
            );
            return Ok(());
        }
        if let Some(GraphicFrameData::Table(table)) = graphic {
            return self.render_table(
                object_id,
                shape_id,
                name,
                rect,
                transform,
                frame_space,
                table,
                stories,
                source_part,
            );
        }
        self.primitives.push(Primitive::Placeholder {
            object_id,
            shape_id: Some(shape_id.to_owned()),
            name: name.to_owned(),
            x: rect.x,
            y: rect.y,
            w: rect.w,
            h: rect.h,
            label: graphic_label(graphic),
            transform,
        });
        Ok(())
    }

    /// Lays a table out into one container primitive. Every fill paints before
    /// every border, or a shared edge is overpainted.
    #[allow(clippy::too_many_arguments)]
    fn render_table(
        &mut self,
        object_id: u32,
        shape_id: &str,
        name: &str,
        rect: PxRect,
        transform: Transform,
        space: Space,
        table: &Table,
        stories: &[StorySnapshot],
        source_part: Option<&str>,
    ) -> Result<(), RenderError> {
        let row_count = table.rows.len();
        let column_count = table.grid.len().max(
            table
                .rows
                .iter()
                .map(|row| row.cells.len())
                .max()
                .unwrap_or_default(),
        );
        if row_count == 0 || column_count == 0 {
            return Ok(());
        }
        let columns = column_edges(&table.grid, column_count, rect);
        let package = self.package;
        let master = self.master;
        let master_levels = self.master_other_style_levels.get_or_insert_with(|| {
            master
                .map(|master| package.master_other_style_levels(master))
                .unwrap_or([false; 9])
        });
        let text_levels = table_text_levels(master, master_levels, &package.presentation);
        let table_style = TableStyleScope::new(package, table);
        let mut heights: Vec<f32> = table.rows.iter().map(|row| emu_to_px(row.height)).collect();
        let mut spans = Vec::new();
        let mut plans = Vec::new();
        let mut story_index = 0;
        for (row_index, row) in table.rows.iter().enumerate() {
            for (column, cell) in row.cells.iter().enumerate() {
                let story = stories.get(story_index);
                story_index += 1;
                if column >= column_count {
                    continue;
                }
                self.charge_shape()?;
                if cell.merged {
                    continue;
                }
                let span = (cell.grid_span as usize).clamp(1, column_count - column);
                let row_span = (cell.row_span as usize).clamp(1, row_count - row_index);
                let content = match story {
                    Some(story) => content_from_story(
                        story,
                        Some(&cell.text),
                        self.slide_number,
                        self.theme,
                        false,
                        self.link_scope(source_part),
                    ),
                    None => content_from_body(
                        &format!("{shape_id}:table:{row_index}:{column}"),
                        &cell.text,
                        self.theme,
                        self.slide_number,
                        self.link_scope(source_part),
                    ),
                };
                let position = TableCellPosition {
                    row: row_index,
                    column,
                    row_count,
                    column_count,
                };
                if !exav_office_base::shim::guard::work(1 + row_span as u64 / 16) {
                    break;
                }
                let style = table_style.cell(position, cell, span, row_span);
                let inherited = table_style_text_body(&style, &text_levels);
                let height = self.cell_text_height(
                    &content,
                    cell_cascade(&cell.text, &inherited),
                    columns[column + span] - columns[column],
                    heights[row_index..row_index + row_span].iter().sum(),
                )?;
                if row_span == 1 {
                    heights[row_index] = heights[row_index].max(height);
                } else {
                    spans.push((row_index, row_span, height));
                }
                plans.push(CellPlan {
                    text: &cell.text,
                    picture_fill: cell.picture_fill.as_ref(),
                    inherited,
                    content,
                    style,
                    row: row_index,
                    column,
                    span,
                    row_span,
                });
            }
        }
        for (row_index, row_span, height) in spans {
            let covered: f32 = heights[row_index..row_index + row_span].iter().sum();
            if height > covered {
                heights[row_index + row_span - 1] += height - covered;
            }
        }
        let mut rows = Vec::with_capacity(row_count + 1);
        let mut bottom = rect.y;
        rows.push(bottom);
        for height in &heights {
            bottom += height;
            rows.push(bottom);
        }
        let start = self.primitives.len();
        for plan in &plans {
            let cell = plan.rect(&columns, &rows);
            let paint = plan
                .style
                .fill
                .as_ref()
                .and_then(|fill| paint(fill, self.theme));
            if plan.picture_fill.is_some() || paint.is_some() {
                let dpi = plan
                    .picture_fill
                    .and_then(|fill| fill.media_part_path.as_deref())
                    .and_then(|path| self.media_part(path))
                    .and_then(|part| image_dpi(&part.bytes));
                self.primitives.push(cell_picture_filled(
                    cell_fill(object_id, cell, paint),
                    plan.picture_fill,
                    dpi,
                    self.theme,
                ));
            }
        }
        for plan in &plans {
            let cell = plan.rect(&columns, &rows);
            let right = cell.x + cell.w;
            let foot = cell.y + cell.h;
            let edges = [
                (&plan.style.top, (cell.x, cell.y), (right, cell.y)),
                (&plan.style.bottom, (cell.x, foot), (right, foot)),
                (&plan.style.left, (cell.x, cell.y), (cell.x, foot)),
                (&plan.style.right, (right, cell.y), (right, foot)),
            ];
            for (outline, from, to) in edges {
                if let Some(stroke) = outline.as_ref().and_then(|line| stroke(line, self.theme)) {
                    self.primitives
                        .push(cell_border(object_id, from, to, stroke));
                }
            }
        }
        let properties = &table.properties;
        let mut cells = Vec::with_capacity(plans.len());
        for plan in &plans {
            let first = self.primitives.len() - start;
            let _ = self.render_text_box(
                object_id,
                shape_id,
                plan.rect(&columns, &rows),
                Transform::default(),
                space,
                (0.0, 0.0),
                plan.content.clone(),
                cell_cascade(plan.text, &plan.inherited),
            )?;
            let header = if properties.first_row && plan.row == 0 {
                Some(TableHeader::Column)
            } else if properties.first_col && plan.column == 0 {
                Some(TableHeader::Row)
            } else {
                None
            };
            cells.push(TableGridCell {
                row: plan.row as u32,
                column: plan.column as u32,
                row_span: plan.row_span as u32,
                column_span: plan.span as u32,
                header,
                primitives: [first as u32, (self.primitives.len() - start) as u32],
            });
        }
        let primitives = self.primitives.split_off(start);
        self.primitives.push(Primitive::Table {
            object_id,
            shape_id: Some(shape_id.to_owned()),
            name: name.to_owned(),
            x: rect.x,
            y: rect.y,
            w: rect.w,
            // The pivot for a rotation or flip is the centre of these bounds, so a
            // turned table keeps the frame's height and clips instead of moving.
            h: if transform.is_identity() {
                (bottom - rect.y).max(rect.h)
            } else {
                rect.h
            },
            label: format!("Table, {row_count} rows, {column_count} columns"),
            primitives,
            transform,
            grid: Some(TableGrid {
                rows: row_count as u32,
                columns: column_count as u32,
                cells,
            }),
        });
        Ok(())
    }

    /// The height a cell's text needs at `width`, insets included. Vertical
    /// writing runs along the height it would be growing, so it keeps `a:tr/@h`
    /// rather than being measured across the cell.
    fn cell_text_height(
        &self,
        content: &TextContent,
        cascade: BodyCascade<'_>,
        width: f32,
        height: f32,
    ) -> Result<f32, RenderError> {
        if TextFlow::from_body_vert(cascade.vertical()) != TextFlow::Horizontal {
            return Ok(0.0);
        }
        let resolved = resolve_content(
            self.renderer,
            self.theme,
            content,
            cascade,
            &mut SubstitutionLog::default(),
        )?;
        let left = cascade.inset_left().unwrap_or(DEFAULT_INSET_HORIZONTAL_EMU);
        let right = cascade
            .inset_right()
            .unwrap_or(DEFAULT_INSET_HORIZONTAL_EMU);
        let top = cascade.inset_top().unwrap_or(DEFAULT_INSET_VERTICAL_EMU);
        let bottom = cascade.inset_bottom().unwrap_or(DEFAULT_INSET_VERTICAL_EMU);
        let rect = PxRect {
            x: 0.0,
            y: 0.0,
            w: (width - emu_to_px(left + right)).max(1.0),
            h: (height - emu_to_px(top + bottom)).max(1.0),
        };
        let text = if cascade.num_col() > 1 {
            self.layout_text_columns(
                &resolved,
                rect,
                cascade,
                autofit_font_scale(cascade.autofit()),
            )?
        } else {
            self.layout_text(&resolved, rect, 1.0, false, true)?
        };
        Ok(text.total_height + emu_to_px(top + bottom))
    }

    fn chart_space(&mut self, graphic: Option<&GraphicFrameData>) -> Option<&'a ChartSpace> {
        let GraphicFrameData::Chart {
            part_path: Some(part_path),
            ..
        } = graphic?
        else {
            return None;
        };
        let theme_part_path = self.theme_part_path;
        self.chart_parts
            .get_or_insert_with(|| {
                let mut index = HashMap::new();
                for part in &self.package.charts {
                    index
                        .entry((part.part_path.as_str(), part.theme_part_path.as_deref()))
                        .or_insert(part);
                }
                index
            })
            .get(&(part_path.as_str(), theme_part_path))
            .map(|part| &part.chart)
    }

    #[allow(clippy::too_many_arguments)]
    fn render_text_box(
        &mut self,
        object_id: u32,
        shape_id: &str,
        rect: PxRect,
        transform: Transform,
        space: Space,
        preset_inset: (f32, f32),
        content: TextContent,
        cascade: BodyCascade<'_>,
    ) -> Result<Option<TextHit>, RenderError> {
        self.substitutions.enter_shape(shape_id);
        let mut resolved = resolve_content(
            self.renderer,
            self.theme,
            &content,
            cascade,
            &mut self.substitutions,
        )?;
        let flow = TextFlow::from_body_vert(cascade.vertical());
        let text_transform = text_transform(transform, flow);
        let text_rect = flow.layout_rect(rect);
        let left = cascade.inset_left().unwrap_or(DEFAULT_INSET_HORIZONTAL_EMU);
        let right = cascade
            .inset_right()
            .unwrap_or(DEFAULT_INSET_HORIZONTAL_EMU);
        let top = cascade.inset_top().unwrap_or(DEFAULT_INSET_VERTICAL_EMU);
        let bottom = cascade.inset_bottom().unwrap_or(DEFAULT_INSET_VERTICAL_EMU);
        let [left, top, right, bottom] = flow.layout_insets([left, top, right, bottom]);
        let (preset_x, preset_y) = preset_inset;
        let content_rect = PxRect {
            x: text_rect.x + emu_to_px(left) + preset_x,
            y: text_rect.y + emu_to_px(top) + preset_y,
            w: (text_rect.w - emu_to_px(left + right) - preset_x * 2.0).max(1.0),
            h: (text_rect.h - emu_to_px(top + bottom) - preset_y * 2.0).max(1.0),
        };
        let mut scale = if content.refit_autofit {
            let steps = [
                (100_000, 0),
                (100_000, 10_000),
                (100_000, 20_000),
                (92_500, 20_000),
                (85_000, 20_000),
                (77_500, 20_000),
                (70_000, 20_000),
                (62_500, 20_000),
                (55_000, 20_000),
                (47_500, 20_000),
                (40_000, 20_000),
                (32_500, 20_000),
                (25_000, 20_000),
            ];
            let mut low = 0;
            let mut high = steps.len() - 1;
            while low < high {
                let mid = (low + high) / 2;
                let (scale, reduction) = steps[mid];
                for paragraph in &mut resolved.paragraphs {
                    paragraph.line_space_reduction = reduction as f32 / 100_000.0;
                }
                let text = self.layout_text_columns(
                    &resolved,
                    content_rect,
                    cascade,
                    scale as f32 / 100_000.0,
                )?;
                if text.total_height <= content_rect.h
                    && text.lines.iter().all(|line| {
                        line.x >= content_rect.x
                            && visible_right(line)
                                <= content_rect.x + content_rect.w + FIT_EPSILON_PX
                    })
                {
                    high = mid;
                } else {
                    low = mid + 1;
                }
            }
            let (scale, reduction) = steps[low];
            for paragraph in &mut resolved.paragraphs {
                paragraph.line_space_reduction = reduction as f32 / 100_000.0;
            }
            self.autofit.insert(
                content.story_id.clone(),
                TextAutofit::Normal {
                    font_scale: Some(f64::from(scale) / 100_000.0),
                    line_space_reduction: Some(f64::from(reduction) / 100_000.0),
                },
            );
            scale as f32 / 100_000.0
        } else {
            autofit_font_scale(cascade.autofit())
        };
        if self.shape_filter.is_some() {
            return Ok(None);
        }
        let mut laid_out = self.layout_text_columns(&resolved, content_rect, cascade, scale)?;
        if cascade.fit_to_box {
            let largest_font = resolved
                .paragraphs
                .iter()
                .flat_map(|paragraph| &paragraph.runs)
                .map(|run| run.style.font_size_pt)
                .fold(1.0_f32, f32::max);
            let minimum_scale = 1.0 / largest_font;
            while laid_out.total_height > content_rect.h
                || laid_out.lines.iter().any(|line| {
                    line.x + line.width > content_rect.x + content_rect.w + FIT_EPSILON_PX
                })
            {
                let next_scale = (scale * 0.8).max(minimum_scale);
                if next_scale >= scale {
                    break;
                }
                scale = next_scale;
                laid_out = self.layout_text_columns(&resolved, content_rect, cascade, scale)?;
            }
        }
        self.line_count += laid_out.lines.len();
        if self.line_count > MAX_TEXT_LINES {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_TEXT_LINES} text lines"
            )));
        }
        let anchor = match cascade.anchor() {
            Some("ctr") => TextAnchor::Center,
            Some("b") => TextAnchor::Bottom,
            _ => TextAnchor::Top,
        };
        let spare_height = content_rect.h - laid_out.total_height;
        let spare_height = if cascade.clips_overflow() {
            spare_height.max(0.0)
        } else {
            spare_height
        };
        let vertical_shift = match anchor {
            TextAnchor::Top => 0.0,
            TextAnchor::Center => spare_height / 2.0,
            TextAnchor::Bottom => spare_height,
        };
        for line in &mut laid_out.lines {
            shift_line(line, 0.0, vertical_shift);
        }
        if flow == TextFlow::VertLeftToRight {
            reverse_line_order(&mut laid_out.lines);
        }
        let display_paragraphs: Vec<_> = resolved
            .paragraphs
            .iter()
            .map(|paragraph| TextParagraph {
                align: Some(paragraph.align),
                level: paragraph.level,
                languages: paragraph.languages.clone(),
                links: paragraph.links.clone(),
                runs: paragraph
                    .runs
                    .iter()
                    .map(|run| TextRun {
                        text: run.text.clone(),
                        font_family: run.style.family.clone(),
                        font_size_pt: autofit_size_pt(run.style.font_size_pt, scale),
                        bold: run.style.bold,
                        italic: run.style.italic,
                        underline: run.style.underline,
                        color: run.style.color.clone(),
                    })
                    .collect(),
            })
            .collect();
        let (left, right) = (text_rect.x - 0.5, text_rect.x + text_rect.w + 0.5);
        let horizontal_overflow = laid_out.lines.iter().any(|line| {
            line.runs
                .iter()
                .filter(|run| !run.text.trim().is_empty())
                .any(|run| run.x < left || run.x + run.width > right)
        });
        let overflow = !cascade.clips_overflow()
            && (laid_out.total_height > content_rect.h || horizontal_overflow);
        let text_shadow = cascade.text_shadow().and_then(|effects| {
            shadow(
                effects,
                self.theme,
                space,
                text_rect,
                text_transform.rotation_deg,
                text_transform.flip_h,
                text_transform.flip_v,
            )
        });
        let story_id = content.story_id;
        let lines = laid_out.lines;
        let placeholder_type = cascade.placeholder.map(|placeholder| {
            normalize_placeholder_type(placeholder.placeholder_type.as_deref()).to_owned()
        });
        let placeholder_prompt = cascade.custom_prompt(&display_paragraphs);
        self.primitives.push(Primitive::TextBox {
            text_shadow,
            object_id,
            shape_id: Some(shape_id.to_owned()),
            story_id: Some(story_id.clone()),
            placeholder_type,
            placeholder_prompt,
            x: text_rect.x,
            y: text_rect.y,
            w: text_rect.w,
            h: text_rect.h,
            anchor,
            paragraphs: display_paragraphs,
            lines: lines.clone(),
            overflow,
            transform: text_transform,
        });
        Ok(Some(TextHit {
            overflow,
            story_id,
            rect: text_rect,
            transform: text_transform,
            lines,
        }))
    }

    fn layout_text_columns(
        &self,
        resolved: &ResolvedContent,
        rect: PxRect,
        cascade: BodyCascade<'_>,
        scale: f32,
    ) -> Result<LayoutText, RenderError> {
        let flow = TextFlow::from_body_vert(cascade.vertical());
        let stacked = flow == TextFlow::Stacked;
        let columns = if flow == TextFlow::Horizontal {
            cascade.num_col()
        } else {
            1
        };
        let gap = emu_to_px(cascade.spc_col()).min(
            (rect.w - f32::from(columns)).max(0.0) / f32::from(columns.saturating_sub(1).max(1)),
        );
        let column_rect = PxRect {
            w: ((rect.w - f32::from(columns - 1) * gap) / f32::from(columns)).max(1.0),
            ..rect
        };
        let mut laid_out =
            self.layout_text(resolved, column_rect, scale, stacked, cascade.wraps())?;
        if columns > 1 {
            flow_text_columns(&mut laid_out, column_rect, columns, gap, cascade.rtl_col());
        }
        Ok(laid_out)
    }

    /// `layout_content` behind the renderer cache.
    fn layout_text(
        &self,
        content: &ResolvedContent,
        rect: PxRect,
        scale: f32,
        stacked: bool,
        wraps: bool,
    ) -> Result<LayoutText, RenderError> {
        let key = text_layout_key(content, rect, scale, stacked, wraps);
        if let Some(text) = self
            .renderer
            .text_layouts
            .lock()
            .ok()
            .and_then(|cache| cache.get(&key))
        {
            return Ok(text);
        }
        let laid_out = layout_content(&self.renderer.fonts, content, rect, scale, stacked, wraps)?;
        if let Ok(mut cache) = self.renderer.text_layouts.lock() {
            cache.insert(key, &laid_out);
        }
        Ok(laid_out)
    }
}

/// One cell of a table, measured and ready to paint.
struct CellPlan<'a> {
    text: &'a TextBody,
    picture_fill: Option<&'a PictureFill>,
    inherited: TextBody,
    content: TextContent,
    style: ResolvedCellStyle,
    row: usize,
    column: usize,
    span: usize,
    row_span: usize,
}

impl CellPlan<'_> {
    fn rect(&self, columns: &[f32], rows: &[f32]) -> PxRect {
        let x = columns[self.column];
        let y = rows[self.row];
        PxRect {
            x,
            y,
            w: columns[self.column + self.span] - x,
            h: rows[self.row + self.row_span] - y,
        }
    }
}

/// Column edges across the frame, scaling a declared grid that disagrees with
/// the frame's own width.
fn column_edges(grid: &[i64], column_count: usize, rect: PxRect) -> Vec<f32> {
    let declared: Vec<f64> = grid
        .iter()
        .map(|width| f64::from(emu_to_px(*width)))
        .collect();
    let widths = normalize_table_column_widths(&declared, column_count, f64::from(rect.w));
    let total: f64 = widths.iter().sum();
    let scale = if total > 0.0 {
        f64::from(rect.w) / total
    } else {
        0.0
    };
    let mut edges = Vec::with_capacity(column_count + 1);
    let mut offset = 0.0;
    edges.push(rect.x);
    for width in widths {
        offset += width * scale;
        edges.push(rect.x + safe_geometry(offset as f32));
    }
    edges
}

/// A cell's own `a:tcPr`, as the top of the style cascade.
fn direct_cell_style(cell: &TableCell) -> TableCellStyle {
    let edge = |outline: &Option<ShapeOutline>| {
        outline
            .clone()
            .map(|outline| TableCellBorder::Line(Box::new(outline)))
    };
    TableCellStyle {
        fill: cell.fill.clone(),
        borders: StyleCellBorders {
            left: edge(&cell.borders.left),
            right: edge(&cell.borders.right),
            top: edge(&cell.borders.top),
            bottom: edge(&cell.borders.bottom),
            inside_horizontal: None,
            inside_vertical: None,
        },
    }
}

fn cell_cascade<'a>(text: &'a TextBody, inherited: &'a TextBody) -> BodyCascade<'a> {
    BodyCascade {
        fit_to_box: false,
        autofit_override: None,
        insets_override: None,
        primary: Some(text),
        layout: None,
        master: Some(inherited),
        master_slide: None,
        default_style: &[],
        default_paragraph: None,
        placeholder: None,
        has_custom_prompt: false,
        style_color: None,
    }
}

fn cell_fill(object_id: u32, rect: PxRect, fill: Option<Paint>) -> Primitive {
    Primitive::Shape {
        clip: None,
        even_odd: false,
        object_id,
        shape_id: None,
        name: String::new(),
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        geometry: "rect".to_owned(),
        path: geometry_path(
            "rect",
            &BTreeMap::new(),
            f64::from(rect.w) / f64::from(rect.h),
        ),
        geometry_fallback: false,
        adjust_values: BTreeMap::new(),
        fill,
        stroke: None,
        shadow: None,
        transform: Transform::default(),
    }
}

fn cell_border(object_id: u32, from: (f32, f32), to: (f32, f32), stroke: Stroke) -> Primitive {
    Primitive::Shape {
        clip: None,
        even_odd: false,
        object_id,
        shape_id: None,
        name: String::new(),
        x: from.0,
        y: from.1,
        w: to.0 - from.0,
        h: to.1 - from.1,
        geometry: "line".to_owned(),
        path: vec![
            GeometryPathCommand::Move { x: 0.0, y: 0.0 },
            GeometryPathCommand::Line { x: 1.0, y: 1.0 },
        ],
        geometry_fallback: false,
        adjust_values: BTreeMap::new(),
        fill: None,
        stroke: Some(stroke),
        shadow: None,
        transform: Transform::default(),
    }
}

/// Text flow relative to the shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TextFlow {
    Horizontal,
    Vert,
    Vert270,
    VertLeftToRight,
    Stacked,
}

impl TextFlow {
    fn from_body_vert(vertical: Option<&str>) -> Self {
        match vertical {
            Some("vert" | "eaVert") => Self::Vert,
            Some("vert270") => Self::Vert270,
            Some("mongolianVert") => Self::VertLeftToRight,
            Some("wordArtVert" | "wordArtVertRtl") => Self::Stacked,
            _ => Self::Horizontal,
        }
    }

    fn rotation_deg(self) -> f32 {
        match self {
            Self::Horizontal | Self::Stacked => 0.0,
            Self::Vert | Self::VertLeftToRight => 90.0,
            Self::Vert270 => -90.0,
        }
    }

    fn layout_rect(self, rect: PxRect) -> PxRect {
        match self {
            Self::Horizontal | Self::Stacked => rect,
            Self::Vert | Self::Vert270 | Self::VertLeftToRight => PxRect {
                x: rect.x + (rect.w - rect.h) / 2.0,
                y: rect.y + (rect.h - rect.w) / 2.0,
                w: rect.h,
                h: rect.w,
            },
        }
    }

    fn layout_insets(self, [left, top, right, bottom]: [i64; 4]) -> [i64; 4] {
        match self {
            Self::Horizontal | Self::Stacked => [left, top, right, bottom],
            Self::Vert | Self::VertLeftToRight => [top, right, bottom, left],
            Self::Vert270 => [bottom, left, top, right],
        }
    }
}

/// Mirrors the lines within the block they occupy, keeping the block in place.
/// The right edge of a line's ink: blanks that hang past the end of a wrapped
/// line, or that were just typed, do not count, as in `aligned_slice`.
fn visible_right(line: &PositionedTextLine) -> f32 {
    let last = line.runs.iter().rev().find_map(|run| {
        let visible = run.text.trim_end_matches(char::is_whitespace);
        (!visible.is_empty()).then(|| {
            (
                run.end - utf16_len(&run.text[visible.len()..]),
                run.letter_spacing_px,
            )
        })
    });
    let Some((end, tracking)) = last else {
        return line.x;
    };
    let right = line
        .caret_stops
        .iter()
        .filter(|stop| stop.position <= end)
        .map(|stop| stop.x)
        .fold(line.x, f32::max);
    let ends_at_right = line
        .caret_stops
        .iter()
        .any(|stop| stop.position == end && stop.x >= right);
    if ends_at_right {
        right - tracking
    } else {
        right
    }
}

fn reverse_line_order(lines: &mut [PositionedTextLine]) {
    let Some(top) = lines.iter().map(|line| line.y).reduce(f32::min) else {
        return;
    };
    let bottom = lines
        .iter()
        .map(|line| line.y + line.height)
        .fold(f32::MIN, f32::max);
    for line in lines {
        shift_line(line, 0.0, top + bottom - line.height - 2.0 * line.y);
    }
}

/// Removes glyph reflections and applies vertical flow.
fn text_transform(shape: Transform, flow: TextFlow) -> Transform {
    if flow == TextFlow::Horizontal && !shape.flip_v {
        return Transform {
            flip_h: false,
            ..shape
        };
    }
    let rotation_deg =
        shape.rotation_deg + if shape.flip_v { 180.0 } else { 0.0 } + flow.rotation_deg();
    Transform {
        rotation_deg: rotation_deg.rem_euclid(360.0),
        flip_h: false,
        flip_v: false,
    }
}

#[derive(Clone, Copy)]
struct BodyCascade<'a> {
    fit_to_box: bool,
    autofit_override: Option<TextAutofit>,
    insets_override: Option<crate::pptx_edit::TextInsets>,
    primary: Option<&'a TextBody>,
    layout: Option<&'a TextBody>,
    master: Option<&'a TextBody>,
    master_slide: Option<&'a SlideMaster>,
    /// `p:defaultTextStyle`, which outranks the master's `otherStyle` for
    /// text outside placeholders.
    default_style: &'a [ParagraphProperties],
    /// `p:defaultTextStyle/a:defPPr`, under every level of `default_style`.
    default_paragraph: Option<&'a ParagraphProperties>,
    placeholder: Option<&'a Placeholder>,
    has_custom_prompt: bool,
    style_color: Option<&'a ColorValue>,
}

impl<'a> BodyCascade<'a> {
    fn custom_prompt(&self, paragraphs: &[TextParagraph]) -> Option<String> {
        if !self.has_custom_prompt
            || paragraphs.len() > 1
            || paragraphs
                .iter()
                .any(|paragraph| paragraph.runs.iter().any(|run| !run.text.is_empty()))
        {
            return None;
        }
        let mut prompt = String::new();
        for (index, paragraph) in self.layout?.paragraphs.iter().enumerate() {
            if index > 0 {
                prompt.push('\n');
            }
            for run in &paragraph.runs {
                prompt.push_str(&run.text);
            }
        }
        Some(prompt)
    }

    /// The shadow the body's text is drawn with. PowerPoint keeps one per run;
    /// the first any level declares stands for the whole box, because a body
    /// that shadows one run shadows them all.
    fn text_shadow(&self) -> Option<&ShapeEffects> {
        [self.primary, self.layout, self.master]
            .into_iter()
            .flatten()
            .find_map(body_text_effects)
    }

    fn clips_overflow(&self) -> bool {
        let vertical = cascade_value(self.primary, self.layout, self.master, |body| {
            body.vertical_overflow
        });
        let horizontal = cascade_value(self.primary, self.layout, self.master, |body| {
            body.horizontal_overflow
        });
        [vertical, horizontal]
            .into_iter()
            .flatten()
            .any(|value| value != TextOverflow::Overflow)
    }

    fn anchor(&self) -> Option<&str> {
        self.primary
            .and_then(|body| body.anchor.as_deref())
            .or_else(|| self.layout.and_then(|body| body.anchor.as_deref()))
            .or_else(|| self.master.and_then(|body| body.anchor.as_deref()))
    }

    fn vertical(&self) -> Option<&str> {
        self.primary
            .and_then(|body| body.vertical.as_deref())
            .or_else(|| self.layout.and_then(|body| body.vertical.as_deref()))
            .or_else(|| self.master.and_then(|body| body.vertical.as_deref()))
    }

    fn num_col(&self) -> u8 {
        cascade_value(self.primary, self.layout, self.master, |body| body.num_col)
            .unwrap_or(1)
            .clamp(1, 16)
    }

    fn spc_col(&self) -> i64 {
        cascade_value(self.primary, self.layout, self.master, |body| body.spc_col)
            .unwrap_or(0)
            .max(0)
    }

    fn rtl_col(&self) -> bool {
        cascade_value(self.primary, self.layout, self.master, |body| body.rtl_col).unwrap_or(false)
    }

    fn space_first_last_para(&self) -> bool {
        cascade_value(self.primary, self.layout, self.master, |body| {
            body.space_first_last_para
        })
        .unwrap_or(false)
    }

    /// `a:bodyPr/@wrap="none"`: every paragraph is one line, however far it
    /// runs past the shape.
    fn wraps(&self) -> bool {
        cascade_value(self.primary, self.layout, self.master, |body| body.wrap).unwrap_or(true)
    }

    fn autofit(&self) -> Option<TextAutofit> {
        self.autofit_override
            .or_else(|| self.primary.and_then(|body| body.autofit))
            .or_else(|| self.layout.and_then(|body| body.autofit))
            .or_else(|| self.master.and_then(|body| body.autofit))
    }

    fn inset_left(&self) -> Option<i64> {
        self.insets_override
            .and_then(|insets| insets.left)
            .or_else(|| {
                cascade_value(self.primary, self.layout, self.master, |body| {
                    body.inset_left
                })
            })
    }

    fn inset_top(&self) -> Option<i64> {
        self.insets_override
            .and_then(|insets| insets.top)
            .or_else(|| {
                cascade_value(self.primary, self.layout, self.master, |body| {
                    body.inset_top
                })
            })
    }

    fn inset_right(&self) -> Option<i64> {
        self.insets_override
            .and_then(|insets| insets.right)
            .or_else(|| {
                cascade_value(self.primary, self.layout, self.master, |body| {
                    body.inset_right
                })
            })
    }

    fn inset_bottom(&self) -> Option<i64> {
        self.insets_override
            .and_then(|insets| insets.bottom)
            .or_else(|| {
                cascade_value(self.primary, self.layout, self.master, |body| {
                    body.inset_bottom
                })
            })
    }

    /// `a:endParaRPr`: what PowerPoint sizes a paragraph by when it carries no
    /// runs of its own.
    fn end_run_properties(&self, index: usize) -> Option<&'a RunProperties> {
        [self.primary, self.layout, self.master]
            .into_iter()
            .flatten()
            .find_map(|body| {
                body.paragraphs
                    .get(index)
                    .and_then(|paragraph| paragraph.end_properties.as_ref())
            })
    }

    fn paragraph_properties(
        &self,
        index: usize,
        level: u32,
        authored: Option<&Bullet>,
    ) -> ParagraphProperties {
        ParagraphCascade {
            primary: self.primary,
            layout: self.layout,
            master: self.master,
            master_slide: self.master_slide,
            default_style: self.default_style,
            default_paragraph: self.default_paragraph,
            placeholder: self.placeholder,
            style_color: self.style_color,
        }
        .properties(index, level, authored)
    }
}

fn cascade_value<T: Copy>(
    primary: Option<&TextBody>,
    layout: Option<&TextBody>,
    master: Option<&TextBody>,
    get: impl Fn(&TextBody) -> Option<T>,
) -> Option<T> {
    primary
        .and_then(&get)
        .or_else(|| layout.and_then(&get))
        .or_else(|| master.and_then(get))
}

#[derive(Clone)]
struct TextContent {
    story_id: String,
    refit_autofit: bool,
    paragraphs: Vec<ContentParagraph>,
}

#[derive(Clone)]
struct ContentParagraph {
    alignment: Option<String>,
    level: u32,
    bullet: Option<Bullet>,
    runs: Vec<ContentRun>,
    /// `a:endParaRPr/@lang` of the source paragraph.
    end_language: Option<String>,
    mirror_languages: MirrorLanguages,
    links: Vec<TextLink>,
}

#[derive(Default)]
struct LinkBudget<'a> {
    work: Cell<usize>,
    spans: Cell<usize>,
    href_bytes: Cell<usize>,
    exhausted: Cell<bool>,
    parts: RefCell<HashMap<usize, PartLinks<'a>>>,
}

#[derive(Default)]
struct PartLinks<'a> {
    by_id: HashMap<&'a str, usize>,
    resolved: HashMap<(usize, bool), ResolvedLink>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResolvedLink {
    None,
    Url(usize),
    Slide(u32),
}

impl LinkBudget<'_> {
    fn charge_work(&self, work: usize) -> bool {
        if self.exhausted.get() {
            return false;
        }
        if work > MAX_LINK_WORK - self.work.get() {
            self.exhausted.set(true);
            return false;
        }
        self.work.set(self.work.get() + work);
        true
    }

    fn charge(&self, href_bytes: usize) -> bool {
        if self.exhausted.get() {
            return false;
        }
        if self.spans.get() >= MAX_LINK_SPANS
            || href_bytes > MAX_LINK_HREF_BYTES - self.href_bytes.get()
        {
            self.exhausted.set(true);
            return false;
        }
        self.spans.set(self.spans.get() + 1);
        self.href_bytes.set(self.href_bytes.get() + href_bytes);
        self.exhausted.set(
            self.spans.get() == MAX_LINK_SPANS || self.href_bytes.get() == MAX_LINK_HREF_BYTES,
        );
        true
    }
}

#[derive(Clone, Copy)]
enum TextLinkTargetRef<'a> {
    Url(&'a str),
    Slide(u32),
    Jump(&'static str),
}

impl TextLinkTargetRef<'_> {
    /// External href comparisons are bounded by `MAX_LINK_HREF_UTF16`.
    fn matches(self, target: &TextLinkTarget) -> bool {
        match (self, target) {
            (Self::Url(href), TextLinkTarget::Url { href: previous }) => href == previous.as_str(),
            (Self::Slide(index), TextLinkTarget::Slide { index: previous }) => index == *previous,
            (Self::Jump(jump), TextLinkTarget::Jump { jump: previous }) => {
                jump == previous.as_str()
            }
            _ => false,
        }
    }

    fn href_bytes(self) -> usize {
        match self {
            Self::Url(href) => href.len(),
            _ => 0,
        }
    }

    fn into_owned(self) -> TextLinkTarget {
        match self {
            Self::Url(href) => TextLinkTarget::Url {
                href: href.to_owned(),
            },
            Self::Slide(index) => TextLinkTarget::Slide { index },
            Self::Jump(jump) => TextLinkTarget::Jump {
                jump: jump.to_owned(),
            },
        }
    }
}

#[derive(Clone, Copy)]
struct TextLinkScope<'a, 'b> {
    package: &'a PptxPackage,
    slides: &'a [Option<String>],
    part: &'b str,
    budget: &'b LinkBudget<'a>,
}

impl<'a> TextLinkScope<'a, '_> {
    fn target(
        &self,
        properties: &RunProperties,
    ) -> Option<(TextLinkTargetRef<'a>, Option<ResolvedLink>)> {
        if self.budget.exhausted.get()
            || (properties.hyperlink_relationship_id.is_none()
                && properties.hyperlink_action.is_none())
            || !self.budget.charge_work(1)
        {
            return None;
        }
        let action = properties.hyperlink_action.as_deref().unwrap_or("");
        if let Some(jump) = action.strip_prefix("ppaction://hlinkshowjump?jump=") {
            let jump = match jump {
                "nextslide" => "next",
                "previousslide" => "previous",
                "firstslide" => "first",
                "lastslide" => "last",
                _ => return None,
            };
            return Some((TextLinkTargetRef::Jump(jump), None));
        }
        if !action.is_empty() && action != "ppaction://hlinksldjump" {
            return None;
        }
        let id = properties.hyperlink_relationship_id.as_deref()?;
        if id.len() > MAX_LINK_RELATIONSHIP_ID_BYTES || id.trim().is_empty() {
            return None;
        }
        let slide_jump = action == "ppaction://hlinksldjump";
        let relationships = self.package.relationships.get(self.part)?;
        let mut parts = self.budget.parts.borrow_mut();
        let part = match parts.entry(relationships.as_ptr() as usize) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if !self.budget.charge_work(relationships.len()) {
                    return None;
                }
                let mut part = PartLinks::default();
                for (index, relationship) in relationships.iter().enumerate() {
                    if relationship.id.len() <= MAX_LINK_RELATIONSHIP_ID_BYTES {
                        part.by_id.entry(relationship.id.as_str()).or_insert(index);
                    }
                }
                entry.insert(part)
            }
        };
        let index = *part.by_id.get(id)?;
        let resolved = match part.resolved.entry((index, slide_jump)) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                let relationship = &relationships[index];
                if !self
                    .budget
                    .charge_work(1 + relationship.target.len() / 4096)
                {
                    return None;
                }
                let resolved = match relationship.target_mode {
                    TargetMode::External if !slide_jump => {
                        let href = relationship.target.as_str();
                        if href.len() > 3 * MAX_LINK_HREF_UTF16
                            || href.encode_utf16().take(MAX_LINK_HREF_UTF16 + 1).count()
                                > MAX_LINK_HREF_UTF16
                            || href.trim().is_empty()
                        {
                            ResolvedLink::None
                        } else {
                            ResolvedLink::Url(index)
                        }
                    }
                    TargetMode::Internal if relationship.has_type("/slide") || slide_jump => {
                        if relationship.target.trim().is_empty() {
                            ResolvedLink::None
                        } else if let Some(index) =
                            relationship.resolved_target.as_deref().and_then(|path| {
                                self.slides
                                    .iter()
                                    .position(|part| part.as_deref() == Some(path))
                            })
                        {
                            u32::try_from(index).map_or(ResolvedLink::None, ResolvedLink::Slide)
                        } else {
                            ResolvedLink::None
                        }
                    }
                    _ => ResolvedLink::None,
                };
                entry.insert(resolved);
                resolved
            }
        };
        match resolved {
            ResolvedLink::None => None,
            ResolvedLink::Url(index) => Some((
                TextLinkTargetRef::Url(&relationships[index].target),
                Some(resolved),
            )),
            ResolvedLink::Slide(index) => Some((TextLinkTargetRef::Slide(index), Some(resolved))),
        }
    }
}

fn source_links(
    source: &crate::pptx_parse::TextParagraph,
    slide_number: i64,
    scope: Option<TextLinkScope<'_, '_>>,
) -> Vec<TextLink> {
    let Some(scope) = scope else {
        return Vec::new();
    };
    let mut links: Vec<TextLink> = Vec::new();
    if scope.budget.exhausted.get() {
        return links;
    }
    let mut offset = 0;
    let mut last_resolved = None;
    for run in &source.runs {
        if scope.budget.exhausted.get() {
            break;
        }
        let start = offset;
        offset += if run.field_type.as_deref() == Some("slidenum") {
            utf16_len(&slide_number.to_string())
        } else {
            utf16_len(&run.text)
        };
        let Some((target, resolved)) = scope.target(&run.properties) else {
            continue;
        };
        if start == offset {
            continue;
        }
        if !scope.budget.charge_work(1) {
            break;
        }
        if let Some(previous) = links.last_mut()
            && previous.end == start
            && ((resolved.is_some() && resolved == last_resolved)
                || target.matches(&previous.target))
        {
            previous.end = offset;
        } else {
            if !scope.budget.charge(target.href_bytes()) {
                break;
            }
            links.push(TextLink {
                start,
                end: offset,
                target: target.into_owned(),
            });
        }
        last_resolved = resolved;
    }
    links
}

#[derive(Clone)]
enum MirrorLanguages {
    Exact(Vec<(u32, Option<String>)>),
    Uniform(Option<String>),
    Unknown,
}

fn known_language(language: Option<&str>) -> Option<&str> {
    language
        .map(str::trim)
        .filter(|tag| !tag.is_empty() && !tag.eq_ignore_ascii_case("x-none"))
}

fn source_language<'a>(
    run: &'a crate::pptx_parse::TextRun,
    paragraph: &'a crate::pptx_parse::TextParagraph,
) -> Option<&'a str> {
    known_language(run.properties.language.as_deref()).or_else(|| {
        known_language(
            paragraph
                .end_properties
                .as_ref()
                .and_then(|properties| properties.language.as_deref()),
        )
    })
}

fn source_language_runs(source: &crate::pptx_parse::TextParagraph, slide_number: i64) -> MirrorLanguages {
    MirrorLanguages::Exact(
        source
            .runs
            .iter()
            .map(|run| {
                let length = if run.field_type.as_deref() == Some("slidenum") {
                    utf16_len(&slide_number.to_string())
                } else {
                    utf16_len(&run.text)
                };
                (length, source_language(run, source).map(str::to_owned))
            })
            .collect(),
    )
}

fn mirror_languages(
    sources: &[&crate::pptx_parse::TextParagraph],
    live: &[&str],
    slide_number: i64,
) -> MirrorLanguages {
    if let [source] = sources
        && same_text(live, &source.runs)
    {
        return source_language_runs(source, slide_number);
    }
    if sources.is_empty() {
        return MirrorLanguages::Unknown;
    }
    let mut language = None;
    let mut unmarked = false;
    for source in sources {
        if source.runs.is_empty()
            && let Some(tag) = known_language(
                source
                    .end_properties
                    .as_ref()
                    .and_then(|properties| properties.language.as_deref()),
            )
        {
            if language.is_some_and(|previous| previous != tag) {
                return MirrorLanguages::Unknown;
            }
            language = Some(tag);
        }
        for run in &source.runs {
            let Some(tag) = source_language(run, source) else {
                unmarked |= !run.text.is_empty();
                continue;
            };
            if language.is_some_and(|previous| previous != tag) {
                return MirrorLanguages::Unknown;
            }
            language = Some(tag);
        }
    }
    if unmarked && language.is_some() {
        return MirrorLanguages::Unknown;
    }
    MirrorLanguages::Uniform(language.map(str::to_owned))
}

fn resolved_languages(
    source: &MirrorLanguages,
    length: u32,
    default_language: Option<&str>,
) -> Vec<TextLanguage> {
    let mut languages: Vec<TextLanguage> = Vec::new();
    let mut offset = 0;
    let mut append = |length: u32, language: Option<&str>| {
        let start = offset;
        offset += length;
        let Some(lang) = known_language(language).or_else(|| known_language(default_language))
        else {
            return;
        };
        if start == offset {
            return;
        }
        if let Some(previous) = languages.last_mut()
            && previous.end == start
            && previous.lang == lang
        {
            previous.end = offset;
            return;
        }
        languages.push(TextLanguage {
            start,
            end: offset,
            lang: lang.to_owned(),
        });
    };
    match source {
        MirrorLanguages::Exact(runs) => {
            for (length, language) in runs {
                append(*length, language.as_deref());
            }
        }
        MirrorLanguages::Uniform(language) => append(length, language.as_deref()),
        MirrorLanguages::Unknown => {}
    }
    languages
}

#[derive(Clone)]
struct ContentRun {
    text: String,
    style: TextStyle,
    /// Byte ranges of `text` with the `a:rPr/@lang` of the source text they come from;
    /// ranges overlap when an edited paragraph can no longer be mapped to its source runs.
    languages: Vec<(std::ops::Range<usize>, Option<String>)>,
}

/// For each story paragraph without a source paragraph (new or split off), the nearest
/// preceding and following paragraphs that have one; their languages stand in for its own.
fn sourced_neighbours<'a>(
    resolved: &[Option<&'a crate::pptx_parse::TextParagraph>],
) -> Vec<[Option<&'a crate::pptx_parse::TextParagraph>; 2]> {
    let mut out = vec![[None, None]; resolved.len()];
    let mut previous = None;
    for (index, source) in resolved.iter().enumerate() {
        out[index][0] = previous;
        if source.is_some() {
            previous = *source;
        }
    }
    let mut next = None;
    for (index, source) in resolved.iter().enumerate().rev() {
        out[index][1] = next;
        if source.is_some() {
            next = *source;
        }
    }
    out
}

fn content_from_story(
    story: &StorySnapshot,
    source: Option<&TextBody>,
    slide_number: i64,
    theme: &Theme,
    with_languages: bool,
    links: Option<TextLinkScope<'_, '_>>,
) -> TextContent {
    TextContent {
        story_id: story.id.clone(),
        refit_autofit: false,
        paragraphs: {
            let resolved: Vec<Option<&crate::pptx_parse::TextParagraph>> = story
                .paragraphs
                .iter()
                .map(|paragraph| {
                    source.and_then(|body| source_paragraph(body, &story.id, &paragraph.id))
                })
                .collect();
            let neighbours = if with_languages {
                sourced_neighbours(&resolved)
            } else {
                Vec::new()
            };
            story
                .paragraphs
                .iter()
                .enumerate()
                .map(|(index, paragraph)| {
                    let source_para = resolved[index];
                    let live: Vec<&str> =
                        paragraph.runs.iter().map(|run| run.text.as_str()).collect();
                    let replacements = source_para
                        .map(|source| slide_number_run_texts(source, &live, slide_number));
                    let insertions = source_para
                        .map(|source| slide_number_insertions(source, &live))
                        .unwrap_or_default();
                    let sources: Vec<&crate::pptx_parse::TextParagraph> =
                        if paragraph.source_paragraphs.len() > 1
                            || (source_para.is_none() && !paragraph.source_paragraphs.is_empty())
                        {
                            paragraph
                                .source_paragraphs
                                .iter()
                                .take(MAX_LANGUAGE_SOURCES)
                                .filter_map(|joined| {
                                    source.and_then(|body| {
                                        source_paragraph(body, &story.id, &joined.id)
                                    })
                                })
                                .collect()
                        } else {
                            source_para.into_iter().collect()
                        };
                    let mirror_languages = if with_languages
                        || paragraph.source_paragraphs.len() > MAX_LANGUAGE_SOURCES
                        || (paragraph.source_paragraphs.len() > 1
                            && sources.len() != paragraph.source_paragraphs.len())
                    {
                        MirrorLanguages::Unknown
                    } else {
                        mirror_languages(&sources, &live, slide_number)
                    };
                    let mut live_languages = if with_languages {
                        if paragraph.source_paragraphs.len() > 1 || source_para.is_some() {
                            live_run_languages(&sources, &live)
                        } else {
                            live_run_languages(
                                &neighbours[index]
                                    .iter()
                                    .flatten()
                                    .copied()
                                    .collect::<Vec<_>>(),
                                &live,
                            )
                        }
                    } else {
                        Vec::new()
                    }
                    .into_iter();
                    let mut runs = Vec::with_capacity(paragraph.runs.len() + insertions.len());
                    let mut insertion_index = 0;
                    let mut offset = 0;
                    for (run_index, run) in paragraph.runs.iter().enumerate() {
                        while insertion_index < insertions.len()
                            && insertions[insertion_index].0 == offset
                        {
                            let source_run = insertions[insertion_index].1;
                            let text = slide_number.to_string();
                            runs.push(ContentRun {
                                languages: if with_languages {
                                    vec![(0..text.len(), source_run.properties.language.clone())]
                                } else {
                                    Vec::new()
                                },
                                text,
                                style: style_from_run_properties(
                                    &source_run.properties,
                                    Some(theme),
                                ),
                            });
                            insertion_index += 1;
                        }
                        offset += run.text.len();
                        let languages = live_languages.next().unwrap_or_default();
                        let replaced = replacements
                            .as_ref()
                            .and_then(|values| values.get(run_index))
                            .and_then(|value| value.clone());
                        let languages = match &replaced {
                            Some(text) if with_languages => east_asian_languages(
                                &mut languages.iter().map(|(_, tag)| tag.as_ref()),
                            )
                            .into_iter()
                            .map(|tag| (0..text.len(), tag))
                            .collect(),
                            _ => languages,
                        };
                        runs.push(ContentRun {
                            languages,
                            text: replaced.unwrap_or_else(|| run.text.clone()),
                            style: run.style.clone(),
                        });
                    }
                    while insertion_index < insertions.len() {
                        let source_run = insertions[insertion_index].1;
                        let text = slide_number.to_string();
                        runs.push(ContentRun {
                            languages: if with_languages {
                                vec![(0..text.len(), source_run.properties.language.clone())]
                            } else {
                                Vec::new()
                            },
                            text,
                            style: style_from_run_properties(&source_run.properties, Some(theme)),
                        });
                        insertion_index += 1;
                    }
                    ContentParagraph {
                        links: match sources.as_slice() {
                            [source]
                                if paragraph.source_paragraphs.len() <= 1
                                    && same_text(&live, &source.runs) =>
                            {
                                source_links(source, slide_number, links)
                            }
                            _ => Vec::new(),
                        },
                        mirror_languages,
                        alignment: paragraph.alignment.clone(),
                        level: paragraph.level,
                        bullet: paragraph
                            .bullet_json
                            .as_deref()
                            .and_then(|json| serde_json::from_str(json).ok()),
                        runs,
                        end_language: source_para
                            .and_then(|source| source.end_properties.as_ref())
                            .and_then(|properties| properties.language.clone()),
                    }
                })
                .collect()
        },
    }
}

/// Resolves inherited slide-number fields.
fn field_text(run: &crate::pptx_parse::TextRun, slide_number: i64) -> String {
    match run.field_type.as_deref() {
        Some("slidenum") => slide_number.to_string(),
        _ => run.text.clone(),
    }
}

fn content_from_body(
    story_id: &str,
    body: &TextBody,
    theme: &Theme,
    slide_number: i64,
    links: Option<TextLinkScope<'_, '_>>,
) -> TextContent {
    TextContent {
        story_id: format!("inherited:{story_id}"),
        refit_autofit: false,
        paragraphs: body
            .paragraphs
            .iter()
            .map(|paragraph| ContentParagraph {
                mirror_languages: source_language_runs(paragraph, slide_number),
                links: source_links(paragraph, slide_number, links),
                alignment: paragraph.properties.alignment.clone(),
                level: paragraph.properties.level,
                bullet: paragraph.properties.bullet.clone(),
                runs: paragraph
                    .runs
                    .iter()
                    .map(|run| {
                        let text = field_text(run, slide_number);
                        ContentRun {
                            languages: vec![(0..text.len(), run.properties.language.clone())],
                            text,
                            style: style_from_properties(&run.properties, theme),
                        }
                    })
                    .collect(),
                end_language: paragraph
                    .end_properties
                    .as_ref()
                    .and_then(|properties| properties.language.clone()),
            })
            .collect(),
    }
}

struct ResolvedContent {
    paragraphs: Vec<ResolvedParagraph>,
    /// `a:bodyPr/@spcFirstLastPara`: the outer paragraphs keep their spacing.
    space_first_last_para: bool,
}

struct ResolvedParagraph {
    align: TextAlign,
    justify: bool,
    level: u32,
    margin_left_px: f32,
    margin_right_px: f32,
    line_spacing: Option<LineSpacing>,
    space_before: Option<LineSpacing>,
    space_after: Option<LineSpacing>,
    line_space_reduction: f32,
    indent_px: f32,
    /// `a:tabLst` stops in pixels from the text area's left edge, ascending.
    tab_stops: Vec<f32>,
    /// Pitch of the implicit stops past the last declared one.
    default_tab_px: f32,
    marker: Option<String>,
    bullet_style: Option<ResolvedStyle>,
    /// `a:pPr/@rtl`: margins, indent, bullet and run order mirror.
    rtl: bool,
    runs: Vec<ResolvedRun>,
    languages: Vec<TextLanguage>,
    links: Vec<TextLink>,
}

struct ResolvedRun {
    text: String,
    start: u32,
    style: ResolvedStyle,
}

#[derive(Clone)]
struct ResolvedStyle {
    face: FontFace,
    family: String,
    font_size_pt: f32,
    /// Size the line box and percentage line spacing read. Small caps shape
    /// smaller than the run was authored at without shortening its line.
    line_font_size_pt: f32,
    /// `spc`: tracking added after every cluster, in points.
    spacing_pt: f32,
    /// `kern`: the smallest size, in points, the run is kerned at.
    kern_pt: Option<f32>,
    baseline_shift_px: f32,
    bold: bool,
    italic: bool,
    underline: bool,
    strike: Option<String>,
    color: String,
    caps: TextCaps,
}

struct ParagraphSource<'a> {
    paragraph: &'a ContentParagraph,
    properties: ParagraphProperties,
    end_properties: Option<&'a RunProperties>,
}

fn paragraph_sources<'a>(
    content: &'a TextContent,
    cascade: BodyCascade<'a>,
) -> Result<impl Iterator<Item = ParagraphSource<'a>> + 'a, RenderError> {
    let total_bytes = content
        .paragraphs
        .iter()
        .flat_map(|paragraph| &paragraph.runs)
        .map(|run| run.text.len())
        .sum::<usize>();
    let total_runs = content
        .paragraphs
        .iter()
        .map(|paragraph| paragraph.runs.len())
        .sum::<usize>();
    if total_bytes > MAX_TEXT_BYTES {
        return Err(RenderError::ResourceLimit(format!(
            "text exceeds {MAX_TEXT_BYTES} bytes"
        )));
    }
    if content.paragraphs.len() > MAX_TEXT_PARAGRAPHS {
        return Err(RenderError::ResourceLimit(format!(
            "more than {MAX_TEXT_PARAGRAPHS} text paragraphs"
        )));
    }
    if total_runs > MAX_TEXT_RUNS {
        return Err(RenderError::ResourceLimit(format!(
            "more than {MAX_TEXT_RUNS} text runs"
        )));
    }
    Ok(content
        .paragraphs
        .iter()
        .enumerate()
        .map(move |(index, paragraph)| {
            let properties =
                cascade.paragraph_properties(index, paragraph.level, paragraph.bullet.as_ref());
            let end_properties = if paragraph.runs.is_empty() {
                cascade.end_run_properties(index)
            } else {
                None
            };
            ParagraphSource {
                paragraph,
                properties,
                end_properties,
            }
        }))
}

fn paragraph_marker(
    paragraph: &ContentParagraph,
    properties: &ParagraphProperties,
    numbering: &mut ListCounters,
) -> Option<String> {
    numbering
        .next(
            properties.bullet.as_ref(),
            paragraph.level,
            paragraph.runs.iter().any(|run| !run.text.is_empty()),
        )
        .map(|marker| marker.text())
}

fn resolve_content(
    renderer: &SlideRenderer,
    theme: &Theme,
    content: &TextContent,
    cascade: BodyCascade<'_>,
    substitutions: &mut SubstitutionLog,
) -> Result<ResolvedContent, RenderError> {
    let sources = paragraph_sources(content, cascade)?;
    let line_space_reduction = autofit_line_space_reduction(cascade.autofit());
    let mut story_offset = 0_u32;
    let mut paragraphs = Vec::with_capacity(content.paragraphs.len());
    let mut numbering = ListCounters::default();
    for source in sources {
        let ParagraphSource {
            paragraph,
            properties,
            end_properties,
        } = source;
        let language = properties
            .default_run
            .as_ref()
            .and_then(|value| value.language.as_deref());
        let mut runs = Vec::with_capacity(paragraph.runs.len().max(1));
        let paragraph_start = story_offset;
        for run in &paragraph.runs {
            let style = substitutions.with_metrics_only(run.text.is_empty(), |substitutions| {
                resolve_style(
                    renderer,
                    theme,
                    &run.style,
                    properties.default_run.as_ref(),
                    substitutions,
                )
            })?;
            let start = story_offset;
            story_offset = story_offset.saturating_add(utf16_len(&run.text));
            let requested =
                resolve_font_request(theme, &run.style, properties.default_run.as_ref()).family;
            let drawn = exav_office_base::ooxml_text::SymbolFont::named(&requested)
                .and_then(|font| font.display_text(&run.text))
                .map(|symbol| symbol.text);
            let mut cased = Vec::new();
            push_cased_runs(
                &mut cased,
                drawn.as_deref().unwrap_or(&run.text),
                start,
                language,
                style,
            );
            if properties.rtl == Some(true) {
                let mut directed = Vec::new();
                for run in cased {
                    split_by_direction(run, &mut directed);
                }
                cased = directed;
            }
            for run in cased {
                renderer.split_by_coverage(run, &mut runs);
            }
        }
        if runs.is_empty() {
            let end_style = end_properties
                .map(|end| style_from_properties(end, theme))
                .unwrap_or_default();
            runs.push(ResolvedRun {
                text: String::new(),
                start: story_offset,
                style: substitutions.with_metrics_only(true, |substitutions| {
                    resolve_style(
                        renderer,
                        theme,
                        &end_style,
                        properties.default_run.as_ref(),
                        substitutions,
                    )
                })?,
            });
        }
        let alignment = paragraph
            .alignment
            .as_deref()
            .or(properties.alignment.as_deref());
        let written_marker = paragraph_marker(paragraph, &properties, &mut numbering);
        let marker = written_marker
            .as_deref()
            .map(|marker| symbol_bullet(marker, properties.bullet_font.as_ref(), theme));
        let bullet_style = written_marker
            .as_deref()
            .zip(marker.as_deref())
            .map(|(written, marker)| {
                let mut style = resolve_bullet_style(
                    renderer,
                    theme,
                    &properties,
                    &runs[0].style,
                    written,
                    substitutions,
                )?;
                let font = properties.bullet_font.as_ref();
                if !bullet_font_draws(renderer, theme, font, style.face.id, marker) {
                    style.color = TRANSPARENT.to_owned();
                }
                Ok::<_, RenderError>(style)
            })
            .transpose()?;
        paragraphs.push(ResolvedParagraph {
            links: paragraph.links.clone(),
            languages: resolved_languages(
                &paragraph.mirror_languages,
                story_offset - paragraph_start,
                language,
            ),
            align: parse_align(alignment),
            justify: is_full_justification(alignment),
            level: paragraph.level,
            margin_left_px: emu_to_px(properties.margin_left.unwrap_or_default()),
            margin_right_px: emu_to_px(properties.margin_right.unwrap_or_default()),
            line_spacing: properties.line_spacing,
            space_before: properties.space_before,
            space_after: properties.space_after,
            line_space_reduction,
            indent_px: emu_to_px(properties.indent.unwrap_or_default()),
            tab_stops: resolve_tab_stops(
                properties.tab_stops.as_deref(),
                properties.margin_left.unwrap_or_default(),
                properties.indent.unwrap_or_default(),
            ),
            default_tab_px: resolve_default_tab(properties.default_tab_size),
            bullet_style,
            marker,
            rtl: properties.rtl.unwrap_or(false),
            runs,
        });
        story_offset = story_offset.saturating_add(1);
    }
    Ok(ResolvedContent {
        paragraphs,
        space_first_last_para: cascade.space_first_last_para(),
    })
}

/// Cases one run for drawing. `a:rPr/@cap` is a display property: the stored
/// run text keeps the author's casing, so only the runs handed to the shaper
/// change and the save projection is untouched.
fn push_cased_runs(
    out: &mut Vec<ResolvedRun>,
    text: &str,
    start: u32,
    language: Option<&str>,
    style: ResolvedStyle,
) {
    if text.is_empty() || style.caps == TextCaps::None {
        out.push(ResolvedRun {
            text: text.to_owned(),
            start,
            style,
        });
        return;
    }
    if style.caps == TextCaps::All {
        out.push(ResolvedRun {
            text: display_uppercase(text, language),
            start,
            style,
        });
        return;
    }
    let mut small = style.clone();
    small.font_size_pt = style.font_size_pt * WORD_SMALL_CAPS_ADVANCE_SCALE;
    let mut offset = start;
    for (lowercase, segment) in case_segments(text) {
        let cased = display_uppercase(segment, language);
        let length = utf16_len(&cased);
        out.push(ResolvedRun {
            text: cased,
            start: offset,
            style: if lowercase {
                small.clone()
            } else {
                style.clone()
            },
        });
        offset = offset.saturating_add(length);
    }
}

/// Uppercases for drawing only, keeping every character's UTF-16 width so the
/// display list still reports the authored story offsets. A character whose
/// uppercase form is wider (ß → SS) stays as authored.
fn display_uppercase(text: &str, language: Option<&str>) -> String {
    text.chars()
        .map(|character| {
            let mut upper = uppercase_for_language(character, language).into_iter();
            match (upper.next(), upper.next()) {
                (Some(single), None) if single.len_utf16() == character.len_utf16() => single,
                _ => character,
            }
        })
        .collect()
}

/// Splits `text` where its characters stop being lowercase, so small caps can
/// draw the lowercase stretches at a reduced size.
fn case_segments(text: &str) -> Vec<(bool, &str)> {
    let mut segments = Vec::new();
    let mut start = 0;
    let mut current = None;
    for (index, character) in text.char_indices() {
        let lowercase = character.is_lowercase();
        if current != Some(lowercase) {
            if let Some(previous) = current {
                segments.push((previous, &text[start..index]));
            }
            start = index;
            current = Some(lowercase);
        }
    }
    if let Some(previous) = current {
        segments.push((previous, &text[start..]));
    }
    segments
}

#[derive(Clone, Serialize)]
#[doc(hidden)]
pub struct RequestedFontFace {
    pub family: String,
    pub bold: bool,
    pub italic: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<String>,
}

fn resolve_font_request(
    theme: &Theme,
    direct: &TextStyle,
    fallback: Option<&RunProperties>,
) -> RequestedFontFace {
    let bold = direct
        .bold
        .or_else(|| fallback.and_then(|value| value.bold))
        .unwrap_or(false);
    let italic = direct
        .italic
        .or_else(|| fallback.and_then(|value| value.italic))
        .unwrap_or(false);
    let family = direct
        .font_family
        .as_deref()
        .filter(|family| family.len() <= 256)
        .or_else(|| {
            fallback
                .and_then(|value| value.font_family.as_deref())
                .filter(|family| family.len() <= 256)
        })
        .map(|family| resolve_font_family(theme, family))
        .unwrap_or_else(|| resolve_theme_font_ref(Some(theme), "+mn-lt"));
    RequestedFontFace {
        family,
        bold,
        italic,
        scripts: Vec::new(),
    }
}

fn bullet_font_request(theme: &Theme, properties: &ParagraphProperties) -> Option<String> {
    let BulletFont::Typeface(family) = properties.bullet_font.as_ref()? else {
        return None;
    };
    Some(resolve_font_family(theme, family))
}

fn resolve_font_family(theme: &Theme, family: &str) -> String {
    if family.starts_with('+') {
        resolve_theme_font_ref(Some(theme), family)
    } else {
        family.to_owned()
    }
}

fn chart_font_request(theme: &Theme, font: &PlotFont) -> RequestedFontFace {
    RequestedFontFace {
        family: resolve_font_family(theme, &font.family),
        bold: font.weight >= 600,
        italic: font.italic,
        scripts: Vec::new(),
    }
}

fn resolve_bullet_style(
    renderer: &SlideRenderer,
    theme: &Theme,
    properties: &ParagraphProperties,
    text: &ResolvedStyle,
    written_marker: &str,
    substitutions: &mut SubstitutionLog,
) -> Result<ResolvedStyle, RenderError> {
    let mut style = text.clone();
    if let Some(family) = bullet_font_request(theme, properties) {
        let emulated = exav_office_base::ooxml_text::SymbolFont::named(&family).is_some_and(|font| {
            written_marker
                .chars()
                .all(|character| font.shape(character).is_some())
        });
        let mut ignored = SubstitutionLog::default();
        let log = if emulated {
            &mut ignored
        } else {
            substitutions
        };
        style.face = renderer.resolve_face(&family, style.bold, style.italic, log)?;
        style.family = style.face.family.clone();
    }
    if let Some(BulletColor::Color(color)) = &properties.bullet_color
        && let Some(color) = resolve_color_value_to_hex_with_theme(Some(color), Some(theme))
    {
        style.color = color;
    }
    style.font_size_pt = match properties.bullet_size {
        Some(BulletSize::Percent(size)) => text.font_size_pt * size as f32,
        Some(BulletSize::Points(size)) => size as f32,
        _ => text.font_size_pt,
    }
    .clamp(1.0, 4_096.0);
    Ok(style)
}

fn resolve_style(
    renderer: &SlideRenderer,
    theme: &Theme,
    direct: &TextStyle,
    fallback: Option<&RunProperties>,
    substitutions: &mut SubstitutionLog,
) -> Result<ResolvedStyle, RenderError> {
    let RequestedFontFace {
        family,
        bold,
        italic,
        ..
    } = resolve_font_request(theme, direct, fallback);
    let face = renderer.resolve_face(&family, bold, italic, substitutions)?;
    let color = direct
        .color
        .as_deref()
        .filter(|color| valid_color(color))
        .map(str::to_owned)
        .or_else(|| fallback.and_then(|value| resolve_paint_color(value.color.as_ref(), theme)))
        .unwrap_or_else(|| "#000000".to_owned());
    let font_size_pt = direct
        .font_size_pt
        .map(|value| value as f32)
        .or_else(|| fallback.and_then(|value| value.font_size_pt.map(|value| value as f32)))
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(DEFAULT_FONT_SIZE_PT)
        .min(4_096.0);
    let spacing_pt = direct
        .spacing_pt
        .or_else(|| fallback.and_then(|value| value.spacing_pt))
        .map(|value| value as f32)
        .filter(|value| value.is_finite())
        .unwrap_or(0.0)
        .clamp(-4_096.0, 4_096.0);
    let baseline_pct = direct
        .baseline_pct
        .or_else(|| fallback.and_then(|value| value.baseline_pct))
        .map(|value| value as f32)
        .filter(|value| value.is_finite())
        .unwrap_or(0.0);
    let kern_pt = direct
        .kern_pt
        .or_else(|| fallback.and_then(|value| value.kern_pt))
        .map(|value| value as f32);
    let baseline_shift_px = points_to_px(font_size_pt) * baseline_pct / 100.0;
    let font_size_pt = if baseline_pct == 0.0 {
        font_size_pt
    } else {
        font_size_pt * SCRIPT_SIZE_RATIO
    };
    Ok(ResolvedStyle {
        family: face.family.clone(),
        face,
        font_size_pt,
        line_font_size_pt: font_size_pt,
        spacing_pt,
        kern_pt,
        baseline_shift_px,
        bold,
        italic,
        underline: direct
            .underline
            .as_deref()
            .or_else(|| fallback.and_then(|value| value.underline.as_deref()))
            .is_some_and(|value| value != "none"),
        strike: direct
            .strike
            .clone()
            .or_else(|| fallback.and_then(|value| value.strike.clone()))
            .filter(|strike| matches!(strike.as_str(), "sngStrike" | "dblStrike")),
        color,
        caps: direct
            .caps
            .or_else(|| fallback.and_then(|value| value.caps))
            .unwrap_or(TextCaps::None),
    })
}

/// Whether `id` already stacks its lines the way `metrics` does.
fn sits_on_own_baseline(fonts: &FontStore, id: FontId, metrics: &FamilyMetrics) -> bool {
    let Ok(own) = fonts.metrics(id) else {
        return true;
    };
    let units = f32::from(own.units_per_em);
    if units <= 0.0 {
        return true;
    }
    let same =
        |theirs: i32, ours: i16| (theirs as f32 / 1000.0 - f32::from(ours) / units).abs() <= 0.002;
    same(metrics.ascent, own.hhea_ascender)
        && same(metrics.descent, own.hhea_descender)
        && same(metrics.line_gap, own.hhea_line_gap)
}

/// The line box the named family measures at `size_px`, in the shape
/// [`single_line_box`] gives a registered face.
fn family_line_box(metrics: &FamilyMetrics, size_px: f32) -> exav_office_base::ooxml_text::LineBox {
    let em = size_px / 1000.0;
    exav_office_base::ooxml_text::LineBox {
        ascent: (metrics.ascent + metrics.line_gap).max(0) as f32 * em,
        descent: (-metrics.descent).max(0) as f32 * em,
        leading: 0.0,
    }
}

/// How wide the family a run names draws `text`, when that family is one we
/// have widths but no face for. `None` for anything the table cannot measure,
/// which keeps the substitute's own advance.
fn named_cluster_width(style: &ResolvedStyle, text: &str, size_px: f32) -> Option<f32> {
    family_cluster_advance(style.face.widths?, text).map(|advance| advance * size_px)
}

/// Optional ligatures are off once glyphs are tracked apart or advanced by the
/// named family's widths: either way every character needs its own cluster, or
/// the browser draws the substitute's narrower ligature into a wider slot.
fn ligature_features(separate: bool) -> &'static [ShapeFeature] {
    run_features(separate, true)
}

/// The features a run shapes with: ligatures off when its characters must
/// keep their own clusters, and kerning off below its `kern` threshold.
/// PowerPoint kerns only at or above `kern`, and not at all at `0`; with no
/// threshold anywhere in the cascade every size is kerned.
fn kerned(kern_pt: Option<f32>, size_pt: f32) -> bool {
    kern_pt.is_none_or(|threshold| threshold > 0.0 && size_pt >= threshold)
}

fn run_features(separate: bool, kerned: bool) -> &'static [ShapeFeature] {
    const LIGA: ShapeFeature = ShapeFeature {
        tag: *b"liga",
        value: 0,
    };
    const CLIG: ShapeFeature = ShapeFeature {
        tag: *b"clig",
        value: 0,
    };
    const KERN: ShapeFeature = ShapeFeature {
        tag: *b"kern",
        value: 0,
    };
    match (separate, kerned) {
        (false, true) => &[],
        (true, true) => &[LIGA, CLIG],
        (false, false) => &[KERN],
        (true, false) => &[LIGA, CLIG, KERN],
    }
}

/// One shaped line of chart text, in the family, weight, slant and pixel size
/// the plot geometry asked for.
fn chart_text_primitive(
    renderer: &SlideRenderer,
    theme: &Theme,
    shape_id: &str,
    text: ChartText<'_>,
    substitutions: &mut SubstitutionLog,
) -> Result<Primitive, RenderError> {
    let RequestedFontFace {
        family,
        bold,
        italic,
        ..
    } = chart_font_request(theme, &text.font);
    let face = renderer.resolve_face(&family, bold, italic, substitutions)?;
    let size_px = safe_geometry(text.font.size_px as f32).clamp(1.0, 4_096.0);
    let tracking = safe_geometry(text.font.letter_spacing_px as f32);
    let browser_metrics = face.line.filter(|_| face.id.to_u32() == BROWSER_FONT_ID);
    let line_box = if let Some(metrics) = browser_metrics {
        family_line_box(metrics, size_px)
    } else {
        let metrics = renderer
            .fonts
            .metrics(face.id)
            .map_err(|error| RenderError::Font(error.to_string()))?;
        single_line_box(metrics, size_px, &CompatFlags::default())
    };
    let pieces = if renderer.browser_coverage_fallback {
        renderer.browser_coverage_pieces(&face, text.text, bold, italic)
    } else {
        renderer.coverage_pieces(&face, text.text, bold, italic)
    };
    let mut shaped_pieces = Vec::with_capacity(pieces.len());
    let mut cursor = 0.0_f32;
    let mut cluster_advance = 0.0_f32;
    let mut started = false;
    for (index, (start, piece_face)) in pieces.iter().enumerate() {
        let end = pieces
            .get(index + 1)
            .map_or(text.text.len(), |(next, _)| *next);
        let piece_face = piece_face.clone().unwrap_or_else(|| face.clone());
        let shaped = shape_face(
            &renderer.fonts,
            &piece_face,
            &text.text[*start..end],
            size_px,
            ligature_features(tracking != 0.0),
        )
        .map_err(|error| RenderError::Font(error.to_string()))?;
        let piece_x = cursor;
        let mut offsets = Vec::with_capacity(shaped.len());
        let mut cluster = None;
        for glyph in &shaped {
            if started && cluster != Some(glyph.cluster) {
                cursor += tracking.max(-cluster_advance);
                cluster_advance = 0.0;
            }
            offsets.push(cursor);
            cursor += glyph.x_advance;
            cluster_advance += glyph.x_advance;
            cluster = Some(glyph.cluster);
            started = true;
        }
        let piece_x = offsets.first().copied().unwrap_or(piece_x);
        shaped_pieces.push((*start, end, piece_face, shaped, offsets, piece_x, cursor));
    }
    let advance = cursor;
    let mut utf16_offsets = vec![0; text.text.len() + 1];
    let mut utf16_end = 0;
    for (index, character) in text.text.char_indices() {
        utf16_offsets[index] = utf16_end;
        utf16_end += character.len_utf16() as u32;
    }
    utf16_offsets[text.text.len()] = utf16_end;
    let box_x = safe_geometry(text.x as f32);
    let box_w = safe_geometry(text.width as f32);
    let align = match text.align {
        PlotTextAlign::Center => TextAlign::Center,
        PlotTextAlign::Start => TextAlign::Left,
    };
    let x = match align {
        TextAlign::Center => box_x + ((box_w - advance) / 2.0).max(0.0),
        _ => box_x,
    };
    let baseline = safe_geometry(text.baseline_y as f32);
    let runs: Vec<PositionedTextRun> = shaped_pieces
        .into_iter()
        .map(
            |(start, end, piece_face, shaped, offsets, piece_x, piece_end)| {
                let glyphs = shaped
                    .iter()
                    .zip(&offsets)
                    .map(|(glyph, offset)| PositionedGlyph {
                        glyph_id: glyph.glyph_id,
                        cluster: utf16_offsets[start + glyph.cluster as usize],
                        x: x + offset,
                        advance: glyph.x_advance,
                        x_offset: glyph.x_offset,
                        y_offset: baseline + glyph.y_offset,
                    })
                    .collect();
                PositionedTextRun {
                    text: text.text[start..end].to_owned(),
                    start: utf16_offsets[start],
                    end: utf16_offsets[end],
                    x: x + piece_x,
                    width: (piece_end - piece_x).max(0.0),
                    font_id: piece_face.id.to_u32(),
                    font_family: piece_face.family.clone(),
                    font_size_px: size_px,
                    bold,
                    italic,
                    underline: false,
                    strike: None,
                    color: text.color.to_owned(),
                    letter_spacing_px: tracking,
                    baseline_offset_px: 0.0,
                    kerning: true,
                    glyphs,
                }
            },
        )
        .collect();
    let width = advance.max(0.0);
    let end = utf16_end;
    Ok(Primitive::TextBox {
        text_shadow: None,
        object_id: text.object_id,
        shape_id: Some(shape_id.to_owned()),
        story_id: None,
        placeholder_type: None,
        placeholder_prompt: None,
        x: box_x,
        y: baseline - line_box.ascent,
        w: box_w.max(x - box_x + width),
        h: line_box.height(),
        anchor: TextAnchor::Top,
        paragraphs: vec![TextParagraph {
            languages: Vec::new(),
            links: Vec::new(),
            align: Some(align),
            level: 0,
            runs: vec![TextRun {
                text: text.text.to_owned(),
                font_family: face.family.clone(),
                font_size_pt: size_px * 72.0 / 96.0,
                bold,
                italic,
                underline: false,
                color: text.color.to_owned(),
            }],
        }],
        lines: vec![PositionedTextLine {
            column_offset: 0.0,
            x,
            y: baseline - line_box.ascent,
            width,
            height: line_box.height(),
            baseline,
            start: 0,
            end,
            runs,
            caret_stops: Vec::new(),
        }],
        overflow: false,
        transform: Transform {
            rotation_deg: safe_geometry(text.rotation_deg as f32),
            ..Transform::default()
        },
    })
}

struct LayoutText {
    lines: Vec<PositionedTextLine>,
    total_height: f32,
}

/// Byte cap on retained text layouts; oldest entry evicts first.
const MAX_TEXT_LAYOUT_BYTES: usize = 16 * 1024 * 1024;

/// Laid-out text keyed by every `layout_content` input.
#[derive(Default)]
struct TextLayoutCache {
    entries: HashMap<Vec<u8>, CachedTextLayout>,
    order: VecDeque<Vec<u8>>,
    bytes: usize,
}

struct CachedTextLayout {
    lines: Vec<PositionedTextLine>,
    total_height: f32,
    bytes: usize,
}

impl TextLayoutCache {
    fn get(&self, key: &[u8]) -> Option<LayoutText> {
        self.entries.get(key).map(|entry| LayoutText {
            lines: entry.lines.clone(),
            total_height: entry.total_height,
        })
    }

    fn insert(&mut self, key: Vec<u8>, text: &LayoutText) {
        let bytes = key.len() * 2 + text_layout_bytes(&text.lines);
        if bytes > MAX_TEXT_LAYOUT_BYTES || self.entries.contains_key(&key) {
            return;
        }
        self.bytes += bytes;
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            CachedTextLayout {
                lines: text.lines.clone(),
                total_height: text.total_height,
                bytes,
            },
        );
        while self.bytes > MAX_TEXT_LAYOUT_BYTES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(entry) = self.entries.remove(&oldest) {
                self.bytes -= entry.bytes;
            }
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.bytes = 0;
    }
}

fn text_layout_bytes(lines: &[PositionedTextLine]) -> usize {
    lines
        .iter()
        .map(|line| {
            size_of::<PositionedTextLine>()
                + line.caret_stops.capacity() * size_of::<CaretStop>()
                + line
                    .runs
                    .iter()
                    .map(|run| {
                        size_of::<PositionedTextRun>()
                            + run.text.capacity()
                            + run.font_family.capacity()
                            + run.color.capacity()
                            + run.glyphs.capacity() * size_of::<PositionedGlyph>()
                    })
                    .sum::<usize>()
        })
        .sum()
}

/// Encodes every argument `layout_content` reads.
fn text_layout_key(
    content: &ResolvedContent,
    rect: PxRect,
    scale: f32,
    stacked: bool,
    wraps: bool,
) -> Vec<u8> {
    let ResolvedContent {
        paragraphs,
        space_first_last_para,
    } = content;
    let text_len: usize = paragraphs
        .iter()
        .flat_map(|paragraph| &paragraph.runs)
        .map(|run| run.text.len())
        .sum();
    let mut key = Vec::with_capacity(64 + text_len);
    key_f32(&mut key, rect.x);
    key_f32(&mut key, rect.y);
    key_f32(&mut key, rect.w);
    key_f32(&mut key, scale);
    key.push(u8::from(stacked));
    key.push(u8::from(wraps));
    key.push(u8::from(*space_first_last_para));
    key_u32(&mut key, paragraphs.len() as u32);
    for paragraph in paragraphs {
        let ResolvedParagraph {
            align,
            justify,
            level,
            margin_left_px,
            margin_right_px,
            line_spacing,
            space_before,
            space_after,
            line_space_reduction,
            indent_px,
            tab_stops,
            default_tab_px,
            marker,
            bullet_style,
            rtl,
            runs,
            languages: _,
            links: _,
        } = paragraph;
        key.push(match align {
            TextAlign::Left => 0,
            TextAlign::Center => 1,
            TextAlign::Right => 2,
            TextAlign::Justify => 3,
        });
        key.push(u8::from(*justify));
        key_u32(&mut key, *level);
        key_f32(&mut key, *margin_left_px);
        key_f32(&mut key, *margin_right_px);
        key_f32(&mut key, *indent_px);
        key_f32(&mut key, *line_space_reduction);
        key_spacing(&mut key, line_spacing);
        key_spacing(&mut key, space_before);
        key_spacing(&mut key, space_after);
        key_u32(&mut key, tab_stops.len() as u32);
        for stop in tab_stops {
            key_f32(&mut key, *stop);
        }
        key_f32(&mut key, *default_tab_px);
        key.push(u8::from(*rtl));
        key_opt_str(&mut key, marker);
        match bullet_style {
            Some(style) => {
                key.push(1);
                key_style(&mut key, style);
            }
            None => key.push(0),
        }
        key_u32(&mut key, runs.len() as u32);
        for ResolvedRun { text, start, style } in runs {
            key_u32(&mut key, *start);
            key_str(&mut key, text);
            key_style(&mut key, style);
        }
    }
    key
}

fn key_u32(key: &mut Vec<u8>, value: u32) {
    key.extend_from_slice(&value.to_le_bytes());
}

fn key_f32(key: &mut Vec<u8>, value: f32) {
    key_u32(key, value.to_bits());
}

fn key_f64(key: &mut Vec<u8>, value: f64) {
    key.extend_from_slice(&value.to_bits().to_le_bytes());
}

fn key_str(key: &mut Vec<u8>, value: &str) {
    key_u32(key, value.len() as u32);
    key.extend_from_slice(value.as_bytes());
}

fn key_opt_str(key: &mut Vec<u8>, value: &Option<String>) {
    match value {
        Some(value) => {
            key.push(1);
            key_str(key, value);
        }
        None => key.push(0),
    }
}

fn key_spacing(key: &mut Vec<u8>, spacing: &Option<LineSpacing>) {
    match spacing {
        Some(LineSpacing::Percent { value }) => {
            key.push(1);
            key_f64(key, *value);
        }
        Some(LineSpacing::Points { value }) => {
            key.push(2);
            key_f64(key, *value);
        }
        None => key.push(0),
    }
}

fn key_style(key: &mut Vec<u8>, style: &ResolvedStyle) {
    let ResolvedStyle {
        face:
            FontFace {
                id,
                family: face_family,
                requested_family,
                widths,
                line,
                line_id,
            },
        family,
        font_size_pt,
        line_font_size_pt,
        spacing_pt,
        kern_pt,
        baseline_shift_px,
        bold,
        italic,
        underline,
        strike,
        color,
        caps,
    } = style;
    key_u32(key, id.to_u32());
    key_u32(key, line_id.to_u32());
    key_str(key, face_family);
    key_str(key, requested_family);
    key.push(u8::from(widths.is_some()));
    key.push(u8::from(line.is_some()));
    key_str(key, family);
    key_f32(key, *font_size_pt);
    key_f32(key, *line_font_size_pt);
    key_f32(key, *spacing_pt);
    key.push(u8::from(kern_pt.is_some()));
    key_f32(key, kern_pt.unwrap_or(0.0));
    key_f32(key, *baseline_shift_px);
    key.push(u8::from(*bold));
    key.push(u8::from(*italic));
    key.push(u8::from(*underline));
    key_opt_str(key, strike);
    key_str(key, color);
    key.push(match caps {
        TextCaps::None => 0,
        TextCaps::Small => 1,
        TextCaps::All => 2,
    });
}

fn layout_content(
    fonts: &FontStore,
    content: &ResolvedContent,
    rect: PxRect,
    scale: f32,
    stacked: bool,
    wraps: bool,
) -> Result<LayoutText, RenderError> {
    let mut lines = Vec::new();
    let mut y = rect.y;
    let mut previous: Option<&ResolvedParagraph> = None;
    for paragraph in &content.paragraphs {
        if let Some(previous) = previous {
            y += spacing_px(previous.space_after, previous, scale)
                + spacing_px(paragraph.space_before, paragraph, scale);
        } else if content.space_first_last_para {
            y += spacing_px(paragraph.space_before, paragraph, scale);
        }
        previous = Some(paragraph);
        let start_margin = if paragraph.rtl {
            paragraph.margin_right_px
        } else {
            paragraph.margin_left_px
        };
        let paragraph_x = rect.x + start_margin.max(0.0);
        let paragraph_width =
            (rect.w - paragraph.margin_left_px.max(0.0) - paragraph.margin_right_px.max(0.0))
                .max(1.0);
        let mut paragraph_lines = layout_paragraph(
            fonts,
            paragraph,
            paragraph_x,
            y,
            paragraph_width,
            scale,
            stacked,
            wraps,
        )?;
        if let Some(last) = paragraph_lines.last() {
            y = last.y + last.height;
        }
        lines.append(&mut paragraph_lines);
        if lines.len() > MAX_TEXT_LINES {
            return Err(RenderError::ResourceLimit(format!(
                "more than {MAX_TEXT_LINES} text lines"
            )));
        }
    }
    if content.space_first_last_para
        && let Some(last) = previous
    {
        y += spacing_px(last.space_after, last, scale);
    }
    Ok(LayoutText {
        total_height: (y - rect.y).max(0.0),
        lines,
    })
}

fn flow_text_columns(text: &mut LayoutText, rect: PxRect, columns: u8, gap: f32, rtl: bool) {
    let trailing_space = text.lines.last().map_or(0.0, |line| {
        text.total_height - (line.y + line.height - rect.y)
    });
    let mut column = 0;
    let mut column_start = rect.y;
    let mut has_lines = false;
    let mut total_height = 0.0_f32;
    for line in &mut text.lines {
        let mut y = line.y - column_start;
        if has_lines && y + line.height > rect.h && column + 1 < columns {
            column += 1;
            column_start = line.y;
            y = 0.0;
        }
        let visual_column = if rtl { columns - 1 - column } else { column };
        line.column_offset = f32::from(visual_column) * (rect.w + gap);
        shift_line(line, line.column_offset, rect.y + y - line.y);
        total_height = total_height.max(y + line.height);
        has_lines = true;
    }
    if let Some(last) = text.lines.last() {
        total_height = total_height.max(last.y + last.height - rect.y + trailing_space);
    }
    text.total_height = total_height;
}

/// Height of a `spcBef` or `spcAft`, whose percentages measure a single line.
fn spacing_px(spacing: Option<LineSpacing>, paragraph: &ResolvedParagraph, scale: f32) -> f32 {
    let height = match spacing {
        Some(LineSpacing::Percent { value }) => {
            let size_pt = paragraph
                .runs
                .iter()
                .map(|run| run.style.font_size_pt)
                .fold(0.0_f32, f32::max);
            value as f32 * SINGLE_LINE_PITCH_EM * points_to_px(autofit_size_pt(size_pt, scale))
        }
        // An autofit font scale shrinks the text, never a spacing written in
        // points: PowerPoint keeps `a:spcBef`/`a:spcAft` at their stated size.
        Some(LineSpacing::Points { value }) => points_to_px(value as f32),
        None => 0.0,
    };
    if height.is_finite() {
        height.max(0.0)
    } else {
        0.0
    }
}

/// `a:pPr/@defTabSz` when the cascade declares none: one inch.
const DEFAULT_TAB_EMU: i64 = 914_400;

/// Pitch of the implicit tab stops, in pixels.
fn resolve_default_tab(size: Option<i64>) -> f32 {
    let pitch = emu_to_px(size.unwrap_or(DEFAULT_TAB_EMU));
    if pitch.is_finite() && pitch >= 1.0 {
        pitch
    } else {
        emu_to_px(DEFAULT_TAB_EMU)
    }
}

/// Declared `a:tabLst` stops, plus the implicit stop a hanging indent
/// puts at the paragraph's left margin — the one a leading tab lands on.
fn resolve_tab_stops(stops: Option<&[i64]>, margin_left: i64, indent: i64) -> Vec<f32> {
    let mut resolved = stops
        .unwrap_or_default()
        .iter()
        .map(|position| emu_to_px(*position))
        .filter(|position| position.is_finite() && *position > 0.0)
        .collect::<Vec<_>>();
    if indent < 0 {
        let hanging = emu_to_px(margin_left);
        if hanging.is_finite() && hanging > 0.0 {
            resolved.push(hanging);
        }
    }
    resolved.sort_by(f32::total_cmp);
    resolved.dedup();
    resolved
}

/// `a:pPr/@indent` as the first line's own offset from the paragraph's left
/// margin. A marker takes the indent instead — it is drawn there and the text
/// still starts at the margin — so only an unmarked paragraph moves, and never
/// past the left edge of the text box.
fn first_line_indent(paragraph: &ResolvedParagraph) -> f32 {
    if paragraph.marker.is_some() || !paragraph.indent_px.is_finite() {
        return 0.0;
    }
    paragraph.indent_px.max(-paragraph.margin_left_px.max(0.0))
}

/// The width a `wrap="none"` body lays its lines against: wide enough that no
/// paragraph in a slide-sized shape reaches it, so each one stays on one line.
const NO_WRAP_WIDTH_PX: f32 = 1.0e6;

/// A stop the pen already sits on does not hold the tab.
const TAB_EPSILON_PX: f32 = 0.01;
/// Slack for a right-aligned line, whose summed advances can land a rounding
/// step past the edge it was placed against.
const FIT_EPSILON_PX: f32 = 0.01;

/// Width one tab takes. The stop is chosen from `offset` — where PowerPoint's
/// pen would be — and the width is measured from `pen`, where ours is; the two
/// differ only for the tab that stands in a hanging indent. The first declared
/// stop past `offset` wins, otherwise the next multiple of the default pitch,
/// and a tab never moves backwards or reaches past the line.
fn tab_advance(offset: f32, pen: f32, stops: &[f32], default_px: f32, limit: f32) -> f32 {
    let limit = if limit.is_finite() {
        limit.max(0.0)
    } else {
        0.0
    };
    if !offset.is_finite() || !pen.is_finite() {
        return 0.0;
    }
    let next = stops
        .iter()
        .copied()
        .find(|stop| *stop > offset + TAB_EPSILON_PX)
        .unwrap_or_else(|| {
            let steps = (offset / default_px).floor() + 1.0;
            if steps.is_finite() {
                steps * default_px
            } else {
                offset + default_px
            }
        });
    (next - pen).clamp(0.0, limit)
}

#[allow(clippy::too_many_arguments)]
fn layout_paragraph(
    fonts: &FontStore,
    paragraph: &ResolvedParagraph,
    x: f32,
    y: f32,
    width: f32,
    scale: f32,
    stacked: bool,
    wraps: bool,
) -> Result<Vec<PositionedTextLine>, RenderError> {
    let mut clusters = shape_paragraph(fonts, paragraph, scale)?;
    if clusters.is_empty() {
        let style = &paragraph.runs[0].style;
        let line_box = spaced_line_box(
            style_line_box(fonts, style, scale)?,
            paragraph,
            points_to_px(autofit_size_pt(style.font_size_pt, scale)),
        );
        return Ok(vec![PositionedTextLine {
            column_offset: 0.0,
            x,
            y,
            width: 0.0,
            height: line_box.height(),
            baseline: y + line_box.ascent,
            start: paragraph.runs[0].start,
            end: paragraph.runs[0].start,
            runs: Vec::new(),
            caret_stops: vec![CaretStop {
                position: paragraph.runs[0].start,
                x,
            }],
        }]);
    }
    let ranges = if stacked {
        // A hard break shapes to no glyph, so stacking it would leave a blank cell.
        (0..clusters.len())
            .filter(|index| !clusters[*index].glyphs.is_empty())
            .map(|index| (index, index + 1))
            .collect()
    } else {
        wrap_clusters(
            &mut clusters,
            if wraps { width } else { NO_WRAP_WIDTH_PX },
            paragraph.margin_left_px.max(0.0),
            first_line_indent(paragraph),
            &paragraph.tab_stops,
            paragraph.default_tab_px,
        )
    };
    let line_count = ranges.len();
    if line_count > MAX_TEXT_LINES {
        return Err(RenderError::ResourceLimit(format!(
            "more than {MAX_TEXT_LINES} text lines"
        )));
    }
    let mut output = Vec::with_capacity(line_count);
    let mut line_y = y;
    for (line_index, (start, end)) in ranges.into_iter().enumerate() {
        let slice = &clusters[start..end];
        let natural_width = line_advance(aligned_slice(slice));
        let stretchable = paragraph.justify
            && line_index + 1 < line_count
            && !slice.last().is_some_and(|cluster| cluster.mandatory);
        let padding = if stretchable {
            justification_padding(&justify_clusters(slice), width)
        } else {
            vec![0.0; slice.len()]
        };
        let stretched = padding.iter().any(|value| *value > 0.0);
        let trailing = if stretched {
            slice
                .iter()
                .rev()
                .take_while(|cluster| cluster_is_blank(cluster))
                .count()
        } else {
            0
        };
        let visible = slice.len() - trailing;
        let advances = slice
            .iter()
            .enumerate()
            .map(|(index, cluster)| {
                if index < visible {
                    cluster.width + padding[index]
                } else {
                    0.0
                }
            })
            .collect::<Vec<_>>();
        let line_width = advances.iter().sum::<f32>() - trailing_tracking(&slice[..visible]);
        let indent = if line_index == 0 {
            first_line_indent(paragraph)
        } else {
            0.0
        };
        let line_start = if paragraph.rtl { x } else { x + indent };
        let line_room = width - indent;
        let line_x = match paragraph.align {
            TextAlign::Center => line_start + ((line_room - natural_width) / 2.0).max(0.0),
            TextAlign::Right => line_start + (line_room - natural_width).max(0.0),
            TextAlign::Left | TextAlign::Justify => line_start,
        };
        let (natural, extents) = clusters_line_box(fonts, slice, scale)?;
        let line_box = shifted_line_box(
            spaced_line_box(natural, paragraph, line_font_size_px(slice, scale)),
            extents,
        );
        let mut caret_stops = vec![CaretStop {
            position: slice[0].start,
            x: line_x,
        }];
        let mut cursor_x = line_x;
        for (cluster, advance) in slice.iter().zip(&advances) {
            cursor_x += advance;
            caret_stops.push(CaretStop {
                position: cluster.end,
                x: cursor_x,
            });
        }
        caret_stops.dedup_by(|left, right| {
            left.position == right.position && left.x.to_bits() == right.x.to_bits()
        });
        let mut runs = positioned_runs(slice, &advances, line_x, line_y + line_box.ascent, scale);
        if paragraph.rtl {
            mirror_line(&mut runs, &mut caret_stops, line_x, line_width);
        }
        output.push(PositionedTextLine {
            column_offset: 0.0,
            x: line_x,
            y: line_y,
            width: line_width,
            height: line_box.height(),
            baseline: line_y + line_box.ascent,
            start: slice[0].start,
            end: slice
                .last()
                .map(|cluster| cluster.end)
                .unwrap_or(slice[0].start),
            runs,
            caret_stops,
        });
        line_y += line_box.height();
    }
    prepend_bullet(fonts, paragraph, (x, width), &mut output, scale)?;
    Ok(output)
}

/// Lays a right-to-left line out from its right edge, in bidi visual order:
/// the runs reverse, except that a stretch of consecutive left-to-right runs
/// keeps its own order. A run of spaces or punctuation reads the way its
/// strong neighbours agree on, else right to left. A right-to-left run mirrors
/// glyph by glyph so it paints in reading order; a left-to-right run keeps its
/// glyphs and moves as a block. Each caret stop sits at the leading edge of
/// the character after it, or at the trailing edge of the line's last run.
fn mirror_line(
    runs: &mut [PositionedTextRun],
    caret_stops: &mut [CaretStop],
    line_x: f32,
    line_width: f32,
) {
    let mirror = 2.0 * line_x + line_width;
    let strong: Vec<Option<bool>> = runs.iter().map(|run| direction(&run.text)).collect();
    let mut seen: Option<bool> = None;
    let before: Vec<Option<bool>> = strong
        .iter()
        .map(|value| {
            let last = seen;
            seen = value.or(seen);
            last
        })
        .collect();
    let mut seen: Option<bool> = None;
    let mut after: Vec<Option<bool>> = strong
        .iter()
        .rev()
        .map(|value| {
            let last = seen;
            seen = value.or(seen);
            last
        })
        .collect();
    after.reverse();
    let ltr: Vec<bool> = (0..runs.len())
        .map(|position| match strong[position] {
            Some(rtl) => !rtl,
            None => before[position] == Some(false) && after[position] == Some(false),
        })
        .collect();
    let old: Vec<f32> = runs.iter().map(|run| run.x).collect();
    let mut placed: Vec<f32> = runs.iter().map(|run| mirror - run.width - run.x).collect();
    let mut index = 0;
    while index < runs.len() {
        if !ltr[index] {
            index += 1;
            continue;
        }
        let end = (index..runs.len())
            .find(|position| !ltr[*position])
            .unwrap_or(runs.len());
        let mut x = placed[index..end].iter().copied().fold(f32::MAX, f32::min);
        for position in index..end {
            placed[position] = x;
            x += runs[position].width;
        }
        index = end;
    }
    let last = runs.len().checked_sub(1);
    for stop in caret_stops.iter_mut() {
        let at = runs.partition_point(|run| run.end <= stop.position);
        let home = match runs.get(at) {
            Some(run) => (run.start <= stop.position).then_some(at),
            None => last.filter(|&last| runs[last].end == stop.position),
        };
        stop.x = match home {
            Some(position) if ltr[position] => placed[position] + (stop.x - old[position]),
            _ => mirror - stop.x,
        };
    }
    for (position, run) in runs.iter_mut().enumerate() {
        if ltr[position] {
            for glyph in &mut run.glyphs {
                glyph.x += placed[position] - old[position];
            }
        } else {
            for glyph in &mut run.glyphs {
                glyph.x = mirror - glyph.x - glyph.advance;
            }
        }
        run.x = placed[position];
    }
}

/// The strong direction of `text`: `Some(true)` for right-to-left script,
/// `Some(false)` for letters and digits of any other, `None` for neither.
fn direction(text: &str) -> Option<bool> {
    text.chars().find_map(char_direction)
}

fn char_direction(character: char) -> Option<bool> {
    if matches!(
        character as u32,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF
    ) {
        Some(true)
    } else if character.is_alphanumeric() {
        Some(false)
    } else {
        None
    }
}

/// Splits a right-to-left paragraph's run where its strong direction turns, so
/// each part reads one way. Spaces and punctuation stay with the text before.
fn split_by_direction(run: ResolvedRun, out: &mut Vec<ResolvedRun>) {
    let mut cuts = vec![0];
    let mut current = None;
    for (index, character) in run.text.char_indices() {
        if let Some(next) = char_direction(character) {
            if current.is_some_and(|current| current != next) {
                cuts.push(index);
            }
            current = Some(next);
        }
    }
    if cuts.len() == 1 {
        out.push(run);
        return;
    }
    let mut offset = run.start;
    for (position, start) in cuts.iter().enumerate() {
        let end = cuts.get(position + 1).copied().unwrap_or(run.text.len());
        let text = &run.text[*start..end];
        out.push(ResolvedRun {
            text: text.to_owned(),
            start: offset,
            style: run.style.clone(),
        });
        offset += utf16_len(text);
    }
}

/// Prepends a marker outside the story's character space.
fn prepend_bullet(
    fonts: &FontStore,
    paragraph: &ResolvedParagraph,
    (x, width): (f32, f32),
    lines: &mut [PositionedTextLine],
    scale: f32,
) -> Result<(), RenderError> {
    let Some(value) = &paragraph.marker else {
        return Ok(());
    };
    let (Some(first), Some(style)) = (lines.first_mut(), paragraph.bullet_style.as_ref()) else {
        return Ok(());
    };
    if value.trim().is_empty() || first.runs.is_empty() {
        return Ok(());
    }
    let bullet_x = (x + paragraph.indent_px).max(x - paragraph.margin_left_px.max(0.0));
    let marker = ResolvedParagraph {
        languages: Vec::new(),
        links: Vec::new(),
        align: paragraph.align,
        justify: false,
        level: paragraph.level,
        margin_left_px: 0.0,
        margin_right_px: 0.0,
        line_spacing: None,
        space_before: None,
        space_after: None,
        line_space_reduction: 0.0,
        indent_px: 0.0,
        tab_stops: Vec::new(),
        default_tab_px: resolve_default_tab(None),
        marker: None,
        bullet_style: None,
        rtl: false,
        runs: vec![ResolvedRun {
            text: value.clone(),
            start: paragraph.runs[0].start,
            style: style.clone(),
        }],
    };
    let clusters = shape_paragraph(fonts, &marker, scale)?;
    if clusters.is_empty() {
        return Ok(());
    }
    let advances = clusters
        .iter()
        .map(|cluster| cluster.width)
        .collect::<Vec<_>>();
    // A right-to-left marker hangs off the right edge the way a left-to-right
    // one hangs off the left.
    let bullet_x = if paragraph.rtl {
        let right =
            (x + width - paragraph.indent_px).min(x + width + paragraph.margin_left_px.max(0.0));
        right - advances.iter().sum::<f32>()
    } else {
        bullet_x
    };
    let mut runs = positioned_runs(&clusters, &advances, bullet_x, first.baseline, scale);
    for run in &mut runs {
        run.start = paragraph.runs[0].start;
        run.end = run.start;
        for glyph in &mut run.glyphs {
            glyph.cluster = run.start;
        }
    }
    runs.append(&mut first.runs);
    first.runs = runs;
    Ok(())
}

struct ShapedCluster {
    text: String,
    start: u32,
    end: u32,
    /// Glyph advances plus `tracking`.
    width: f32,
    /// Part of `width` that is the gap after the cluster, dropped at a line's end.
    tracking: f32,
    run_index: usize,
    style: Arc<ResolvedStyle>,
    glyphs: Vec<ClusterGlyph>,
    break_after: bool,
    mandatory: bool,
    /// A `U+0009` cluster, whose width the tab stops decide per line.
    tab: bool,
}

struct ClusterGlyph {
    glyph_id: u32,
    cluster: u32,
    x: f32,
    advance: f32,
    x_offset: f32,
    y_offset: f32,
}

fn shape_paragraph(
    fonts: &FontStore,
    paragraph: &ResolvedParagraph,
    scale: f32,
) -> Result<Vec<ShapedCluster>, RenderError> {
    let full_text = paragraph
        .runs
        .iter()
        .map(|run| run.text.as_str())
        .collect::<String>();
    let breaks = presentation_break_opportunities(&full_text)
        .into_iter()
        .map(|value| (value.byte_index, value.mandatory))
        .collect::<HashMap<_, _>>();
    let mut clusters = Vec::new();
    let mut global_byte = 0_usize;
    for (run_index, run) in paragraph.runs.iter().enumerate() {
        let style = Arc::new(run.style.clone());
        let mut segment_start = 0_usize;
        let mut source_start = run.start;
        for (byte_index, character) in run.text.char_indices() {
            if character != '\n' && character != '\t' {
                continue;
            }
            add_shaped_segment(
                SegmentShape {
                    fonts,
                    run,
                    run_index,
                    style: &style,
                    text: &run.text[segment_start..byte_index],
                    run_byte_start: segment_start,
                    source_start,
                    global_run_byte: global_byte,
                    scale,
                    breaks: &breaks,
                },
                &mut clusters,
            )?;
            let start = source_start + utf16_len(&run.text[segment_start..byte_index]);
            let hard = character == '\n';
            clusters.push(ShapedCluster {
                text: character.to_string(),
                start,
                end: start + 1,
                width: 0.0,
                tracking: 0.0,
                run_index,
                style: Arc::clone(&style),
                glyphs: Vec::new(),
                break_after: true,
                mandatory: hard,
                tab: !hard,
            });
            segment_start = byte_index + character.len_utf8();
            source_start = start + 1;
        }
        add_shaped_segment(
            SegmentShape {
                fonts,
                run,
                run_index,
                style: &style,
                text: &run.text[segment_start..],
                run_byte_start: segment_start,
                source_start,
                global_run_byte: global_byte,
                scale,
                breaks: &breaks,
            },
            &mut clusters,
        )?;
        global_byte += run.text.len();
    }
    Ok(clusters)
}

struct SegmentShape<'a> {
    fonts: &'a FontStore,
    run: &'a ResolvedRun,
    run_index: usize,
    style: &'a Arc<ResolvedStyle>,
    text: &'a str,
    run_byte_start: usize,
    source_start: u32,
    global_run_byte: usize,
    scale: f32,
    breaks: &'a HashMap<usize, bool>,
}

/// The em advance of a character the browser draws for a family without a
/// width table: an East Asian full-width character fills its em box, anything
/// else, halfwidth forms and kana voicing marks included, takes half of it.
fn browser_default_advance(character: char) -> f32 {
    if matches!(character as u32,
        0x1100..=0x115f | 0x2e80..=0x303e | 0x3041..=0x3098 | 0x309b..=0x33ff | 0x3400..=0x4dbf |
        0x4e00..=0x9fff | 0xa000..=0xa4cf | 0xa960..=0xa97f | 0xac00..=0xd7a3 |
        0xf900..=0xfaff | 0xfe30..=0xfe4f | 0xff00..=0xff60 | 0xffe0..=0xffe6 |
        0x20000..=0x3fffd)
    {
        1.0
    } else {
        0.5
    }
}

fn shape_face(
    fonts: &FontStore,
    face: &FontFace,
    text: &str,
    size_px: f32,
    features: &[ShapeFeature],
) -> Result<Vec<ShapedGlyph>, exav_office_base::ooxml_text::FontError> {
    if face.id.to_u32() != BROWSER_FONT_ID {
        return shape(fonts, face.id, text, size_px, features);
    }
    let mut glyphs = Vec::new();
    let mut characters = text.char_indices().peekable();
    while let Some((index, character)) = characters.next() {
        let first = glyphs.len();
        glyphs.push(ShapedGlyph {
            glyph_id: 0,
            cluster: index as u32,
            x_advance: face.widths.map_or_else(
                || browser_default_advance(character),
                |metrics| family_advance(metrics, character).unwrap_or(0.5),
            ) * size_px,
            x_offset: 0.0,
            y_offset: 0.0,
        });
        if let Some(&(_, mark)) = characters.peek()
            && let Some(advance) = match face.widths {
                Some(metrics) => family_composed_kana_advance(metrics, character, mark),
                None => (matches!(mark, '\u{3099}' | '\u{309a}')
                    && browser_default_advance(character) == 1.0)
                    .then_some(1.0),
            }
        {
            characters.next();
            glyphs.push(ShapedGlyph {
                glyph_id: 0,
                cluster: index as u32,
                x_advance: 0.0,
                x_offset: 0.0,
                y_offset: 0.0,
            });
            glyphs[first].x_advance = advance * size_px;
        }
    }
    Ok(glyphs)
}

fn add_shaped_segment(
    request: SegmentShape<'_>,
    output: &mut Vec<ShapedCluster>,
) -> Result<(), RenderError> {
    let SegmentShape {
        fonts,
        run,
        run_index,
        style,
        text,
        run_byte_start,
        mut source_start,
        global_run_byte,
        scale,
        breaks,
    } = request;
    if text.is_empty() {
        return Ok(());
    }
    let size_pt = autofit_size_pt(run.style.font_size_pt, scale);
    let size_px = points_to_px(size_pt);
    let tracking = points_to_px(run.style.spacing_pt * scale);
    let shaped = shape_face(
        fonts,
        &run.style.face,
        text,
        size_px,
        run_features(
            tracking != 0.0 || run.style.face.widths.is_some(),
            kerned(run.style.kern_pt, size_pt),
        ),
    )
    .map_err(|error| RenderError::Font(error.to_string()))?;
    let mut glyphs_by_cluster: HashMap<usize, Vec<ShapedGlyph>> = HashMap::new();
    for glyph in shaped {
        let start = glyph.cluster as usize;
        if start < text.len() && text.is_char_boundary(start) {
            glyphs_by_cluster.entry(start).or_default().push(glyph);
        }
    }
    let mut starts = text
        .char_indices()
        .filter(|(start, _)| *start == 0 || glyphs_by_cluster.contains_key(start))
        .map(|(start, _)| start)
        .collect::<Vec<_>>();
    starts.push(text.len());
    for pair in starts.windows(2) {
        let start_byte = pair[0];
        let end_byte = pair[1];
        if start_byte == end_byte {
            continue;
        }
        let text_slice = &text[start_byte..end_byte];
        let source_end = source_start + utf16_len(text_slice);
        let mut glyph_x = 0.0;
        let mut glyphs = Vec::new();
        for glyph in glyphs_by_cluster.remove(&start_byte).unwrap_or_default() {
            glyphs.push(ClusterGlyph {
                glyph_id: glyph.glyph_id,
                cluster: source_start,
                x: glyph_x,
                advance: glyph.x_advance,
                x_offset: glyph.x_offset,
                y_offset: glyph.y_offset,
            });
            glyph_x += glyph.x_advance;
        }
        // The glyphs keep the advances of the face that draws them, so a
        // backend laying the run out itself still sees where each one ends and
        // places the next cluster at the x this width put it.
        let cluster_width = named_cluster_width(&run.style, text_slice, size_px).unwrap_or(glyph_x);
        let global_end = global_run_byte + run_byte_start + end_byte;
        let tracking = tracking.max(-cluster_width);
        if !exav_office_base::shim::guard::memory(200) {
            return Err(RenderError::ResourceLimit("text of a slide".to_owned()));
        }
        output.push(ShapedCluster {
            text: text_slice.to_owned(),
            start: source_start,
            end: source_end,
            width: cluster_width + tracking,
            tracking,
            run_index,
            style: Arc::clone(style),
            glyphs,
            break_after: breaks.contains_key(&global_end),
            mandatory: breaks.get(&global_end).copied().unwrap_or(false),
            tab: false,
        });
        source_start = source_end;
    }
    Ok(())
}

/// The part of a line that centring and right alignment measure: a space at
/// the end of a wrapped line hangs past the margin, so PowerPoint does not
/// count it when it places the line.
fn aligned_slice(clusters: &[ShapedCluster]) -> &[ShapedCluster] {
    let end = clusters
        .iter()
        .rposition(|cluster| !cluster.text.chars().all(char::is_whitespace))
        .map_or(0, |index| index + 1);
    &clusters[..end]
}

/// Measures a line without its trailing tracking gap.
fn line_advance(clusters: &[ShapedCluster]) -> f32 {
    clusters.iter().map(|cluster| cluster.width).sum::<f32>() - trailing_tracking(clusters)
}

fn trailing_tracking(clusters: &[ShapedCluster]) -> f32 {
    clusters
        .iter()
        .rev()
        .find(|cluster| cluster.text != "\n")
        .map_or(0.0, |cluster| cluster.tracking)
}

/// Greedy line fill. Tab clusters take their width here, from the pen's offset
/// in the text area, so the wrap and the painted line agree on where a tab
/// lands: the greedy walk reaches a cluster in its final line's position last.
fn wrap_clusters(
    clusters: &mut [ShapedCluster],
    width: f32,
    left_offset: f32,
    first_line_indent: f32,
    stops: &[f32],
    default_tab_px: f32,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut start = 0;
    let mut line_index = 0;
    while start < clusters.len() {
        let indent = if line_index == 0 {
            first_line_indent
        } else {
            0.0
        };
        let width = (width - indent).max(1.0);
        let left_offset = left_offset + indent;
        let mut cursor = start;
        let mut line_width = 0.0;
        let mut last_break = None;
        let mut end = clusters.len();
        while cursor < clusters.len() {
            if clusters[cursor].tab {
                let pen = left_offset + line_width;
                clusters[cursor].width =
                    tab_advance(pen, pen, stops, default_tab_px, width - line_width);
            }
            let cluster = &clusters[cursor];
            // A space that lands at the end of a line hangs past the edge
            // instead of pushing the word before it down, which is what lets
            // PowerPoint fit a word we were breaking one early (#797).
            if cluster.text != "\n"
                && !cluster.tab
                && !cluster.text.chars().all(char::is_whitespace)
                && line_width + cluster.width - cluster.tracking > width + FIT_EPSILON_PX / 2.0
                && cursor > start
            {
                end = last_break
                    .filter(|candidate| *candidate > start)
                    .unwrap_or(cursor);
                break;
            }
            line_width += cluster.width;
            cursor += 1;
            if cluster.break_after {
                last_break = Some(cursor);
            }
            if cluster.mandatory {
                end = cursor;
                break;
            }
        }
        if cursor == clusters.len() {
            end = clusters.len();
        }
        if end <= start {
            end = start + 1;
        }
        ranges.push((start, end));
        start = end;
        line_index += 1;
    }
    // A paragraph ending in `a:br` keeps the empty line the break opened, the
    // way PowerPoint does; a centred or bottom-anchored body is half a line
    // out without it (#797).
    if clusters.last().is_some_and(|cluster| cluster.text == "\n")
        && let Some(last) = ranges.last_mut()
        && last.1 - last.0 > 1
    {
        last.1 -= 1;
        ranges.push((clusters.len() - 1, clusters.len()));
    }
    ranges
}

fn positioned_runs(
    clusters: &[ShapedCluster],
    advances: &[f32],
    line_x: f32,
    baseline: f32,
    scale: f32,
) -> Vec<PositionedTextRun> {
    let mut output: Vec<PositionedTextRun> = Vec::new();
    let mut cursor_x = line_x;
    let mut trailing_tracking = 0.0_f32;
    let mut run_direction = None;
    for (index, cluster) in clusters.iter().enumerate() {
        if cluster.text == "\n" {
            continue;
        }
        let baseline_offset_px = cluster.style.baseline_shift_px * scale;
        let turns = matches!(
            (run_direction, direction(&cluster.text)),
            (Some(current), Some(next)) if current != next
        );
        let append = !turns
            && output.last().is_some_and(|run| {
                run.end == cluster.start
                    && run.font_id == cluster.style.face.id.to_u32()
                    && run.letter_spacing_px == cluster.tracking
                    && run.baseline_offset_px == baseline_offset_px
                    && run.font_family == cluster.style.family
                    && run.font_size_px
                        == points_to_px(autofit_size_pt(cluster.style.font_size_pt, scale))
                    && run.bold == cluster.style.bold
                    && run.italic == cluster.style.italic
                    && run.underline == cluster.style.underline
                    && run.strike == cluster.style.strike
                    && run.color == cluster.style.color
                    && run.kerning
                        == kerned(
                            cluster.style.kern_pt,
                            autofit_size_pt(cluster.style.font_size_pt, scale),
                        )
            });
        if !append {
            run_direction = None;
            if let Some(previous) = output.last_mut() {
                previous.width -= trailing_tracking;
            }
            output.push(PositionedTextRun {
                text: String::new(),
                start: cluster.start,
                end: cluster.start,
                x: cursor_x,
                width: 0.0,
                font_id: cluster.style.face.id.to_u32(),
                font_family: cluster.style.family.clone(),
                font_size_px: points_to_px(autofit_size_pt(cluster.style.font_size_pt, scale)),
                bold: cluster.style.bold,
                italic: cluster.style.italic,
                underline: cluster.style.underline,
                strike: cluster.style.strike.clone(),
                color: cluster.style.color.clone(),
                letter_spacing_px: cluster.tracking,
                baseline_offset_px,
                kerning: kerned(
                    cluster.style.kern_pt,
                    autofit_size_pt(cluster.style.font_size_pt, scale),
                ),
                glyphs: Vec::new(),
            });
        }
        run_direction = run_direction.or_else(|| direction(&cluster.text));
        let Some(run) = output.last_mut() else {
            continue;
        };
        run.text.push_str(&cluster.text);
        run.end = cluster.end;
        for glyph in &cluster.glyphs {
            run.glyphs.push(PositionedGlyph {
                glyph_id: glyph.glyph_id,
                cluster: glyph.cluster,
                x: cursor_x + glyph.x,
                advance: glyph.advance,
                x_offset: glyph.x_offset,
                y_offset: baseline - baseline_offset_px + glyph.y_offset,
            });
        }
        let advance = advances.get(index).copied().unwrap_or(cluster.width);
        run.width += advance;
        cursor_x += advance;
        trailing_tracking = cluster.tracking;
    }
    if let Some(last) = output.last_mut() {
        last.width -= trailing_tracking;
    }
    output
}

/// What justification needs to know about one cluster.
struct JustifyCluster {
    width: f32,
    break_after: bool,
    blank: bool,
}

fn justify_clusters(clusters: &[ShapedCluster]) -> Vec<JustifyCluster> {
    let last_visible = clusters
        .iter()
        .rposition(|cluster| !cluster_is_blank(cluster));
    clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| JustifyCluster {
            width: cluster.width
                - if Some(index) == last_visible {
                    cluster.tracking
                } else {
                    0.0
                },
            break_after: cluster.break_after,
            blank: cluster_is_blank(cluster),
        })
        .collect()
}

fn cluster_is_blank(cluster: &ShapedCluster) -> bool {
    !cluster.text.is_empty() && cluster.text.chars().all(char::is_whitespace)
}

/// Extra width to add after each cluster so the line fills `available`. Only
/// the break opportunities inside the line stretch, so the glyphs spread while
/// the words stay whole; trailing blanks are excluded from both the measurement
/// and the stretch, which lands the last glyph on the far edge.
fn justification_padding(clusters: &[JustifyCluster], available: f32) -> Vec<f32> {
    let mut padding = vec![0.0; clusters.len()];
    let trailing = clusters
        .iter()
        .rev()
        .take_while(|cluster| cluster.blank)
        .count();
    let visible = clusters.len() - trailing;
    let width: f32 = clusters[..visible]
        .iter()
        .map(|cluster| cluster.width)
        .sum();
    let extra = available - width;
    if !extra.is_finite() || extra <= 0.0 || visible == 0 {
        return padding;
    }
    let gaps: Vec<usize> = clusters[..visible]
        .iter()
        .enumerate()
        .take(visible.saturating_sub(1))
        .filter(|(_, cluster)| cluster.break_after)
        .map(|(index, _)| index)
        .collect();
    if gaps.is_empty() {
        return padding;
    }
    let share = extra / gaps.len() as f32;
    for index in gaps {
        padding[index] = share;
    }
    padding
}

fn clusters_line_box(
    fonts: &FontStore,
    clusters: &[ShapedCluster],
    scale: f32,
) -> Result<(exav_office_base::ooxml_text::LineBox, ShiftExtents), RenderError> {
    let mut ascent: f32 = 0.0;
    let mut descent: f32 = 0.0;
    let mut leading: f32 = 0.0;
    let mut shifted_ascent: f32 = 0.0;
    let mut shifted_descent: f32 = 0.0;
    let mut seen = HashSet::new();
    for cluster in clusters {
        if !seen.insert(cluster.run_index) {
            continue;
        }
        let line = style_line_box(fonts, &cluster.style, scale)?;
        let shift = cluster.style.baseline_shift_px * scale;
        ascent = ascent.max(line.ascent);
        descent = descent.max(line.descent);
        leading = leading.max(line.leading);
        shifted_ascent = shifted_ascent.max((line.ascent + shift).max(0.0));
        shifted_descent = shifted_descent.max((line.descent - shift).max(0.0));
    }
    Ok((
        exav_office_base::ooxml_text::LineBox {
            ascent,
            descent,
            leading,
        },
        ShiftExtents {
            ascent: (shifted_ascent - ascent).max(0.0),
            descent: (shifted_descent - descent).max(0.0),
        },
    ))
}

/// How far super/subscript ink reaches past the unshifted line box.
#[derive(Clone, Copy, Default)]
struct ShiftExtents {
    ascent: f32,
    descent: f32,
}

/// Spacing sets the pitch of the unshifted box; shifted ink then pushes the
/// edges back out so a raised or lowered run is never clipped.
fn shifted_line_box(line: exav_office_base::ooxml_text::LineBox, extents: ShiftExtents) -> exav_office_base::ooxml_text::LineBox {
    exav_office_base::ooxml_text::LineBox {
        ascent: line.ascent + extents.ascent,
        descent: line.descent + extents.descent,
        leading: line.leading,
    }
}

fn style_line_box(
    fonts: &FontStore,
    style: &ResolvedStyle,
    scale: f32,
) -> Result<exav_office_base::ooxml_text::LineBox, RenderError> {
    let size_px = points_to_px(autofit_size_pt(style.line_font_size_pt, scale));
    if let Some(named) = style.face.line {
        return Ok(family_line_box(named, size_px));
    }
    let metrics = fonts
        .metrics(style.face.line_id)
        .map_err(|error| RenderError::Font(error.to_string()))?;
    Ok(single_line_box(metrics, size_px, &CompatFlags::default()))
}

/// Largest font size on this line.
fn line_font_size_px(clusters: &[ShapedCluster], scale: f32) -> f32 {
    clusters
        .iter()
        .map(|cluster| points_to_px(autofit_size_pt(cluster.style.line_font_size_pt, scale)))
        .fold(0.0_f32, f32::max)
}

/// Round normal-autofit sizes to whole points, preserving authored sizes otherwise.
fn autofit_size_pt(size_pt: f32, scale: f32) -> f32 {
    if scale >= 1.0 {
        return size_pt;
    }
    (size_pt * scale).round().max(1.0)
}

/// `a:normAutofit/@fontScale`, applied verbatim: PowerPoint stores the scale it
/// computed when the text last changed and re-fits only on edit, never on render.
fn autofit_font_scale(autofit: Option<TextAutofit>) -> f32 {
    match autofit {
        Some(TextAutofit::Normal { font_scale, .. }) => {
            font_scale.unwrap_or(1.0).clamp(0.1, 1.0) as f32
        }
        _ => 1.0,
    }
}

/// `a:normAutofit/@lnSpcReduction`, subtracted from percentage line spacing.
fn autofit_line_space_reduction(autofit: Option<TextAutofit>) -> f32 {
    match autofit {
        Some(TextAutofit::Normal {
            line_space_reduction,
            ..
        }) => line_space_reduction.unwrap_or(0.0).clamp(0.0, 0.9) as f32,
        _ => 0.0,
    }
}

/// Apply paragraph spacing to a measured line box.
fn spaced_line_box(
    content: exav_office_base::ooxml_text::LineBox,
    paragraph: &ResolvedParagraph,
    size_px: f32,
) -> exav_office_base::ooxml_text::LineBox {
    if content.height() <= 0.0 {
        return content;
    }
    let reduction = paragraph.line_space_reduction;
    let single = SINGLE_LINE_PITCH_EM * size_px;
    let target = match paragraph.line_spacing {
        // An exact line spacing is a measurement, not a font size, so the
        // autofit scale leaves it alone.
        Some(LineSpacing::Points { value }) => points_to_px(value as f32),
        Some(LineSpacing::Percent { value }) => (value as f32 - reduction).max(0.0) * single,
        None => (1.0 - reduction) * single,
    };
    if !target.is_finite() || target < 0.0 {
        return content;
    }
    // PowerPoint splits the room a line box does not fill evenly above and
    // below it, so a paragraph whose spacing asks for more than its face
    // measures starts that much lower.
    if target >= content.height() {
        let slack = (target - content.ascent - content.descent) / 2.0;
        return exav_office_base::ooxml_text::LineBox {
            ascent: content.ascent + slack,
            leading: slack,
            ..content
        };
    }
    scale_line_box(content, target / content.height())
}

fn scale_line_box(line: exav_office_base::ooxml_text::LineBox, factor: f32) -> exav_office_base::ooxml_text::LineBox {
    exav_office_base::ooxml_text::LineBox {
        ascent: line.ascent * factor,
        descent: line.descent * factor,
        leading: line.leading * factor,
    }
}

fn shift_line(line: &mut PositionedTextLine, x: f32, y: f32) {
    line.x += x;
    line.y += y;
    line.baseline += y;
    for stop in &mut line.caret_stops {
        stop.x += x;
    }
    for run in &mut line.runs {
        run.x += x;
        for glyph in &mut run.glyphs {
            glyph.x += x;
            glyph.y_offset += y;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct PxRect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

impl PxRect {
    fn contains(self, x: f32, y: f32) -> bool {
        x >= self.x && x <= self.x + self.w && y >= self.y && y <= self.y + self.h
    }
}

#[derive(Clone, Copy)]
struct Affine {
    xx: f64,
    xy: f64,
    yx: f64,
    yy: f64,
    tx: f64,
    ty: f64,
}

impl Affine {
    const IDENTITY: Self = Self {
        xx: 1.0,
        xy: 0.0,
        yx: 0.0,
        yy: 1.0,
        tx: 0.0,
        ty: 0.0,
    };

    fn for_shape(rect: PxRect, transform: Transform) -> Self {
        let (sin, cos) = fmath::sin_cos(f64::from(transform.rotation_deg).to_radians());
        let width = f64::from(rect.w);
        let height = f64::from(rect.h);
        let flipped_width = if transform.flip_h { -width } else { width };
        let flipped_height = if transform.flip_v { -height } else { height };
        let (xx, xy) = (cos * flipped_width, -sin * flipped_height);
        let (yx, yy) = (sin * flipped_width, cos * flipped_height);
        Self {
            xx,
            xy,
            yx,
            yy,
            tx: f64::from(rect.x) + width / 2.0 - (xx + xy) / 2.0,
            ty: f64::from(rect.y) + height / 2.0 - (yx + yy) / 2.0,
        }
    }

    fn point(self, x: f64, y: f64) -> (f64, f64) {
        (
            self.xx * x + self.xy * y + self.tx,
            self.yx * x + self.yy * y + self.ty,
        )
    }

    fn inverse_point(self, x: f64, y: f64) -> (f64, f64) {
        let dx = x - self.tx;
        let dy = y - self.ty;
        let determinant = self.xx * self.yy - self.xy * self.yx;
        (
            (self.yy * dx - self.xy * dy) / determinant,
            (self.xx * dy - self.yx * dx) / determinant,
        )
    }

    fn reorient_about(self, rect: PxRect, orientation: Orientation) -> Self {
        let (sin, cos) = fmath::sin_cos(orientation.rotation_deg.to_radians());
        let flip_x = if orientation.flip_h { -1.0 } else { 1.0 };
        let flip_y = if orientation.flip_v { -1.0 } else { 1.0 };
        let (xx, xy) = (cos * flip_x, -sin * flip_y);
        let (yx, yy) = (sin * flip_x, cos * flip_y);
        let (cx, cy) = (
            f64::from(rect.x) + f64::from(rect.w) / 2.0,
            f64::from(rect.y) + f64::from(rect.h) / 2.0,
        );
        // The inner transform fixes its pivot, so the composed map agrees with the outer map there.
        Self {
            xx,
            xy,
            yx,
            yy,
            tx: self.tx + ((self.xx - xx) * cx + (self.xy - xy) * cy),
            ty: self.ty + ((self.yx - yx) * cx + (self.yy - yy) * cy),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
struct Orientation {
    rotation_deg: f64,
    flip_h: bool,
    flip_v: bool,
}

impl Orientation {
    fn compose(self, inner: &ShapeTransform) -> Self {
        let sign = if self.flip_h ^ self.flip_v { -1.0 } else { 1.0 };
        let rotation_deg = self.rotation_deg + sign * (inner.rotation_deg % 360.0);
        Self {
            rotation_deg: rotation_deg.rem_euclid(360.0) % 360.0,
            flip_h: self.flip_h ^ inner.flip_h,
            flip_v: self.flip_v ^ inner.flip_v,
        }
    }
}

#[derive(Clone, Copy)]
struct Space {
    origin_x: f32,
    origin_y: f32,
    scale_x: f32,
    scale_y: f32,
    centers: Affine,
    orientation: Orientation,
}

impl Space {
    fn root() -> Self {
        Self {
            origin_x: 0.0,
            origin_y: 0.0,
            scale_x: 1.0 / EMU_PER_CSS_PIXEL,
            scale_y: 1.0 / EMU_PER_CSS_PIXEL,
            centers: Affine::IDENTITY,
            orientation: Orientation::default(),
        }
    }

    fn map_transform(self, transform: &ShapeTransform) -> PxRect {
        PxRect {
            x: safe_geometry(self.origin_x + transform.x as f32 * self.scale_x),
            y: safe_geometry(self.origin_y + transform.y as f32 * self.scale_y),
            w: safe_geometry(transform.width as f32 * self.scale_x).abs(),
            h: safe_geometry(transform.height as f32 * self.scale_y).abs(),
        }
    }

    fn for_group(self, rect: PxRect, transform: &ShapeTransform) -> Self {
        let child_width = transform.child_width.unwrap_or(transform.width);
        let child_height = transform.child_height.unwrap_or(transform.height);
        if child_width == 0 || child_height == 0 {
            return Self {
                centers: self.centers,
                orientation: self.orientation,
                ..Self::root()
            };
        }
        let scale_x = safe_geometry(rect.w / child_width as f32);
        let scale_y = safe_geometry(rect.h / child_height as f32);
        let child_x = transform.child_x.unwrap_or_default() as f32;
        let child_y = transform.child_y.unwrap_or_default() as f32;
        let origin_x = safe_geometry(rect.x - child_x * scale_x);
        let origin_y = safe_geometry(rect.y - child_y * scale_y);
        Self {
            origin_x,
            origin_y,
            scale_x,
            scale_y,
            ..self
        }
    }

    fn for_rendered_group(
        self,
        rect: PxRect,
        frame: &ShapeTransform,
        child_mapping: Option<&ShapeTransform>,
    ) -> Self {
        child_mapping
            .map(|transform| self.for_group(rect, transform))
            .unwrap_or(self)
            .with_orientation_about(rect, self.orientation.compose(frame))
    }

    fn with_orientation_about(self, rect: PxRect, orientation: Orientation) -> Self {
        if orientation == self.orientation {
            return self;
        }
        Self {
            centers: self.centers.reorient_about(rect, orientation),
            orientation,
            ..self
        }
    }

    fn place_shape(self, rect: PxRect, shape: &ShapeTransform) -> (PxRect, Transform) {
        if self.orientation == Orientation::default() {
            let rect = if self.centers.tx == 0.0 && self.centers.ty == 0.0 {
                rect
            } else {
                PxRect {
                    x: safe_geometry((f64::from(rect.x) + self.centers.tx) as f32),
                    y: safe_geometry((f64::from(rect.y) + self.centers.ty) as f32),
                    ..rect
                }
            };
            return (
                rect,
                Transform {
                    rotation_deg: shape.rotation_deg as f32,
                    flip_h: shape.flip_h,
                    flip_v: shape.flip_v,
                },
            );
        }
        let half_width = f64::from(rect.w) / 2.0;
        let half_height = f64::from(rect.h) / 2.0;
        let (cx, cy) = self.centers.point(
            f64::from(rect.x) + half_width,
            f64::from(rect.y) + half_height,
        );
        let orientation = self.orientation.compose(shape);
        (
            PxRect {
                x: safe_geometry((cx - half_width) as f32),
                y: safe_geometry((cy - half_height) as f32),
                ..rect
            },
            Transform {
                rotation_deg: orientation.rotation_deg as f32 % 360.0,
                flip_h: orientation.flip_h,
                flip_v: orientation.flip_v,
            },
        )
    }
}

struct HitRegion {
    shape_id: String,
    rect: PxRect,
    hit_rect: PxRect,
    transform: Transform,
    bent_connector: Option<BentConnectorHit>,
    text: Option<TextHit>,
}

impl HitRegion {
    /// Maps slide coordinates into the shape frame.
    fn local_point(&self, x: f32, y: f32) -> (f32, f32) {
        local_point(self.rect, self.transform, x, y)
    }
}

#[derive(Default)]
struct BentConnectorHit {
    points: Vec<(f64, f64)>,
    tolerance: f64,
    miter_radius: f64,
}

impl BentConnectorHit {
    fn from_primitive(primitive: &Primitive) -> Option<Self> {
        let Primitive::Shape {
            geometry,
            path,
            x,
            y,
            w,
            h,
            stroke,
            ..
        } = primitive
        else {
            return None;
        };
        let bent = matches!(
            geometry.as_str(),
            "bentConnector2" | "bentConnector3" | "bentConnector4" | "bentConnector5"
        );
        let Some(stroke) = stroke
            .as_ref()
            .filter(|stroke| stroke.width.is_finite() && stroke.width > 0.0)
        else {
            return bent.then(Self::default);
        };
        let radius = f64::from(stroke.width) / 2.0;
        if !bent {
            if !matches!(
                geometry.as_str(),
                "line"
                    | "straightConnector1"
                    | "curvedConnector2"
                    | "curvedConnector3"
                    | "curvedConnector4"
                    | "curvedConnector5"
            ) || !((*w > 0.0 && *h == 0.0) || (*h > 0.0 && *w == 0.0))
            {
                return None;
            }
            let (x, y) = (f64::from(*x), f64::from(*y));
            return Some(Self {
                points: vec![(x, y), (x + f64::from(*w), y + f64::from(*h))],
                tolerance: radius.max(3.0),
                miter_radius: 0.0,
            });
        }
        let points = path
            .iter()
            .map(|command| match *command {
                GeometryPathCommand::Move { x: px, y: py }
                | GeometryPathCommand::Line { x: px, y: py } => (
                    f64::from(*x) + px * f64::from(*w),
                    f64::from(*y) + py * f64::from(*h),
                ),
                _ => unreachable!("bent connector paths contain only straight segments"),
            })
            .collect();
        Some(Self {
            points,
            tolerance: radius.max(3.0),
            miter_radius: if matches!(stroke.join.as_deref(), Some("round" | "bevel")) {
                0.0
            } else {
                radius
            },
        })
    }

    fn contains(&self, x: f32, y: f32) -> bool {
        let (x, y) = (f64::from(x), f64::from(y));
        if self.points.windows(2).any(|pair| {
            let (ax, ay) = pair[0];
            let (bx, by) = pair[1];
            let dx = (ax.min(bx) - x).max(x - ax.max(bx)).max(0.0);
            let dy = (ay.min(by) - y).max(y - ay.max(by)).max(0.0);
            dx * dx + dy * dy <= self.tolerance * self.tolerance
        }) {
            return true;
        }
        if self.miter_radius == 0.0 {
            return false;
        }
        let legs = self.points.windows(2).filter(|pair| pair[0] != pair[1]);
        legs.clone().zip(legs.skip(1)).any(|(incoming, outgoing)| {
            let (ax, ay) = incoming[0];
            let (bx, by) = incoming[1];
            let (cx, cy) = outgoing[1];
            let (dx, dy) = (x - bx, y - by);
            if dx.abs() > self.miter_radius || dy.abs() > self.miter_radius {
                return false;
            }
            (ay == by && cx == bx && (ax - bx) * dx < 0.0 && (cy - by) * dy < 0.0)
                || (ax == bx && cy == by && (cx - bx) * dx < 0.0 && (ay - by) * dy < 0.0)
        })
    }
}

struct TextHit {
    overflow: bool,
    story_id: String,
    rect: PxRect,
    transform: Transform,
    lines: Vec<PositionedTextLine>,
}

impl TextHit {
    /// Maps slide coordinates into the text frame.
    fn local_point(&self, x: f32, y: f32) -> (f32, f32) {
        local_point(self.rect, self.transform, x, y)
    }
}

/// Maps a slide point back into the unrotated frame `rect` was laid out in.
fn local_point(rect: PxRect, transform: Transform, x: f32, y: f32) -> (f32, f32) {
    if transform.is_identity() {
        return (x, y);
    }
    let center_x = rect.x + rect.w / 2.0;
    let center_y = rect.y + rect.h / 2.0;
    let (sin, cos) = fmath::sin_cosf(transform.rotation_deg.to_radians());
    let dx = x - center_x;
    let dy = y - center_y;
    let mut local_x = dx * cos + dy * sin;
    let mut local_y = dy * cos - dx * sin;
    if transform.flip_h {
        local_x = -local_x;
    }
    if transform.flip_v {
        local_y = -local_y;
    }
    (center_x + local_x, center_y + local_y)
}

fn nearest_line(lines: &[PositionedTextLine], x: f32, y: f32) -> Option<&PositionedTextLine> {
    let columns = lines
        .windows(2)
        .any(|pair| pair[1].column_offset != pair[0].column_offset);
    let distance = |line: &PositionedTextLine| {
        let dx = distance_to_interval(x, line.x, line.x + line.width);
        let dy = distance_to_interval(y, line.y, line.y + line.height);
        if columns { dx * dx + dy * dy } else { dy }
    };
    lines
        .iter()
        .min_by(|left, right| distance(left).total_cmp(&distance(right)))
}

fn distance_to_interval(value: f32, start: f32, end: f32) -> f32 {
    if value < start {
        start - value
    } else if value > end {
        value - end
    } else {
        0.0
    }
}

fn find_node(nodes: &[ShapeNode], id: u32) -> Option<&ShapeNode> {
    for node in nodes {
        if node.id() == id {
            return Some(node);
        }
        if let ShapeNode::Group(group) = node
            && let Some(found) = find_node(&group.children, id)
        {
            return Some(found);
        }
    }
    None
}

fn node_base(node: &ShapeNode) -> &crate::pptx_parse::ShapeBase {
    match node {
        ShapeNode::Shape(shape) => &shape.base,
        ShapeNode::Picture(shape) => &shape.base,
        ShapeNode::GraphicFrame(shape) => &shape.base,
        ShapeNode::Group(shape) => &shape.base,
    }
}

fn node_placeholder(node: &ShapeNode) -> Option<&Placeholder> {
    node_base(node).placeholder.as_ref()
}

fn node_fill(node: &ShapeNode) -> Option<&ShapeFill> {
    match node {
        ShapeNode::Shape(shape) => shape.fill.as_ref(),
        ShapeNode::Picture(shape) => shape.fill.as_ref(),
        ShapeNode::GraphicFrame(_) | ShapeNode::Group(_) => None,
    }
}

fn node_style(node: &ShapeNode) -> Option<&ShapeStyle> {
    match node {
        ShapeNode::Shape(shape) => shape.style.as_deref(),
        ShapeNode::Picture(picture) => picture.style.as_deref(),
        _ => None,
    }
}

fn merge_outline(direct: &ShapeOutline, fallback: Option<&ShapeOutline>) -> ShapeOutline {
    let Some(fallback) = fallback else {
        return direct.clone();
    };
    ShapeOutline {
        width: direct.width.or(fallback.width),
        color: direct.color.clone().or_else(|| {
            direct
                .gradient
                .is_none()
                .then(|| fallback.color.clone())
                .flatten()
        }),
        gradient: direct.gradient.clone().or_else(|| {
            direct
                .color
                .is_none()
                .then(|| fallback.gradient.clone())
                .flatten()
        }),
        style: direct.style.clone().or_else(|| fallback.style.clone()),
        cap: direct.cap.clone().or_else(|| fallback.cap.clone()),
        join: direct.join.clone().or_else(|| fallback.join.clone()),
        head_end: direct
            .head_end
            .clone()
            .or_else(|| fallback.head_end.clone()),
        tail_end: direct
            .tail_end
            .clone()
            .or_else(|| fallback.tail_end.clone()),
    }
}

fn node_outline(node: &ShapeNode) -> Option<&ShapeOutline> {
    match node {
        ShapeNode::Shape(shape) => shape.outline.as_ref(),
        ShapeNode::Picture(shape) => shape.outline.as_ref(),
        ShapeNode::GraphicFrame(_) | ShapeNode::Group(_) => None,
    }
}

fn source_rect(crop: Option<&PictureCrop>) -> Option<(f64, f64, f64, f64)> {
    let Some(crop) = crop else {
        return Some((0.0, 0.0, 1.0, 1.0));
    };
    let fraction = |value: i32| f64::from(value) / 100_000.0;
    let (left, top) = (fraction(crop.left), fraction(crop.top));
    let (width, height) = (
        1.0 - left - fraction(crop.right),
        1.0 - top - fraction(crop.bottom),
    );
    if width <= 0.0 || height <= 0.0 {
        return None;
    }
    Some((-left / width, -top / height, 1.0 / width, 1.0 / height))
}

/// Maps a metafile clip rectangle into the picture box, or `None` when the clip
/// leaves nothing of the box visible.
/// whether a metafile clip would hide any of `path`, in the normalised space
/// `metafile_clip_path` works in.
fn clipped_away(path: &[GeometryPathCommand], clip: [f64; 4], rect: (f64, f64, f64, f64)) -> bool {
    let Some(bounds) = metafile_clip_path(clip, rect) else {
        return true;
    };
    let (mut left, mut top, mut right, mut bottom) = (f64::MAX, f64::MAX, f64::MIN, f64::MIN);
    for command in &bounds {
        if let GeometryPathCommand::Move { x, y } | GeometryPathCommand::Line { x, y } = command {
            left = left.min(*x);
            top = top.min(*y);
            right = right.max(*x);
            bottom = bottom.max(*y);
        }
    }
    let outside = |x: &f64, y: &f64| *x < left || *x > right || *y < top || *y > bottom;
    path.iter().any(|command| match command {
        GeometryPathCommand::Move { x, y } | GeometryPathCommand::Line { x, y } => outside(x, y),
        GeometryPathCommand::Quad { cpx, cpy, x, y } => outside(cpx, cpy) || outside(x, y),
        GeometryPathCommand::Cubic {
            cp1x,
            cp1y,
            cp2x,
            cp2y,
            x,
            y,
        } => outside(cp1x, cp1y) || outside(cp2x, cp2y) || outside(x, y),
        GeometryPathCommand::Close => false,
    })
}

fn metafile_clip_path(
    clip: [f64; 4],
    rect: (f64, f64, f64, f64),
) -> Option<Vec<GeometryPathCommand>> {
    let (x0, y0, w, h) = rect;
    let left = (x0 + clip[0] * w).max(0.0);
    let top = (y0 + clip[1] * h).max(0.0);
    let right = (x0 + clip[2] * w).min(1.0);
    let bottom = (y0 + clip[3] * h).min(1.0);
    if !(left < right && top < bottom) {
        return None;
    }
    Some(vec![
        GeometryPathCommand::Move { x: left, y: top },
        GeometryPathCommand::Line { x: right, y: top },
        GeometryPathCommand::Line {
            x: right,
            y: bottom,
        },
        GeometryPathCommand::Line { x: left, y: bottom },
        GeometryPathCommand::Close,
    ])
}

/// Maps a path measured in the metafile's frame into the picture box.
fn place_in_source_rect(path: &mut [GeometryPathCommand], rect: (f64, f64, f64, f64)) {
    if rect == (0.0, 0.0, 1.0, 1.0) {
        return;
    }
    let (x0, y0, w, h) = rect;
    let place = |x: &mut f64, y: &mut f64| {
        *x = x0 + *x * w;
        *y = y0 + *y * h;
    };
    for command in path {
        match command {
            GeometryPathCommand::Move { x, y } | GeometryPathCommand::Line { x, y } => place(x, y),
            GeometryPathCommand::Quad { cpx, cpy, x, y } => {
                place(cpx, cpy);
                place(x, y);
            }
            GeometryPathCommand::Cubic {
                cp1x,
                cp1y,
                cp2x,
                cp2y,
                x,
                y,
            } => {
                place(cp1x, cp1y);
                place(cp2x, cp2y);
                place(x, y);
            }
            GeometryPathCommand::Close => {}
        }
    }
}

fn node_effects(node: &ShapeNode) -> Option<&ShapeEffects> {
    match node {
        ShapeNode::Shape(shape) => shape.effects.as_ref(),
        ShapeNode::Picture(shape) => shape.shape_effects.as_ref(),
        ShapeNode::GraphicFrame(_) | ShapeNode::Group(_) => None,
    }
}

fn node_text(node: &ShapeNode) -> Option<&TextBody> {
    match node {
        ShapeNode::Shape(shape) => shape.text.as_ref(),
        _ => None,
    }
}

fn node_group_transform(node: &ShapeNode) -> Option<&ShapeTransform> {
    match node {
        ShapeNode::Group(group) => Some(&group.base.transform),
        _ => None,
    }
}

/// The first `a:effectLst` any of a body's runs or level defaults declares.
fn body_text_effects(body: &TextBody) -> Option<&ShapeEffects> {
    let paragraph_runs = body.paragraphs.iter().flat_map(|paragraph| {
        paragraph
            .runs
            .iter()
            .map(|run| &run.properties)
            .chain(paragraph.properties.default_run.as_ref())
    });
    let level_defaults = body
        .list_style
        .iter()
        .chain(body.default_list_style.as_deref())
        .filter_map(|properties| properties.default_run.as_ref());
    paragraph_runs
        .chain(level_defaults)
        .find_map(|properties| properties.effects.as_ref())
        .filter(|effects| effects.outer_shadow.is_some())
}

/// A run that carries an `a:hlinkClick` is drawn in the theme's `hlink` colour
/// and underlined, over whatever the placeholder would otherwise give it.
fn style_from_properties(properties: &RunProperties, theme: &Theme) -> TextStyle {
    let linked = properties.hyperlink_relationship_id.is_some();
    TextStyle {
        bold: properties.bold,
        italic: properties.italic,
        font_size_pt: properties.font_size_pt,
        color: resolve_paint_color(properties.color.as_ref(), theme)
            .or_else(|| linked.then(|| format!("#{}", get_theme_color(Some(theme), "hlink")))),
        font_family: properties.font_family.clone(),
        underline: properties
            .underline
            .clone()
            .or_else(|| linked.then(|| "sng".to_owned())),
        strike: properties.strike.clone(),
        spacing_pt: properties.spacing_pt,
        baseline_pct: properties.baseline_pct,
        kern_pt: properties.kern_pt,
        caps: properties.caps,
    }
}

/// The transform a shape draws at. Without an extent it takes the inherited
/// one, keeping its own orientation when its node spells out a transform.
fn resolved_transform_value(
    shape: &ShapeSnapshot,
    original: Option<&ShapeNode>,
    layout: Option<&ShapeNode>,
    master: Option<&ShapeNode>,
) -> ShapeTransform {
    let own = ShapeTransform {
        x: shape.x,
        y: shape.y,
        width: shape.width,
        height: shape.height,
        rotation_deg: shape.rotation_deg,
        flip_h: shape.flip_h,
        flip_v: shape.flip_v,
        ..ShapeTransform::default()
    };
    let zero_axis = (own.width > 0 && own.height == 0) || (own.width == 0 && own.height > 0);
    if (own.width > 0 && own.height > 0)
        || (zero_axis
            && matches!(
                shape.geometry.as_str(),
                "line"
                    | "straightConnector1"
                    | "bentConnector2"
                    | "bentConnector3"
                    | "bentConnector4"
                    | "bentConnector5"
                    | "curvedConnector2"
                    | "curvedConnector3"
                    | "curvedConnector4"
                    | "curvedConnector5"
            ))
    {
        return own;
    }
    let Some(inherited) = [original, layout, master]
        .into_iter()
        .flatten()
        .map(|node| &node_base(node).transform)
        .find(|transform| transform.width > 0 && transform.height > 0)
    else {
        return own;
    };
    if original.is_some_and(|node| node_base(node).transform != ShapeTransform::default()) {
        ShapeTransform {
            rotation_deg: own.rotation_deg,
            flip_h: own.flip_h,
            flip_v: own.flip_v,
            ..inherited.clone()
        }
    } else {
        inherited.clone()
    }
}

/// Resolves bitmap effect colours against the theme.
fn image_effects(effects: &[BlipEffect], theme: &Theme) -> Vec<ImageEffect> {
    image_effects_with_placeholder(effects, theme, None)
}

fn image_effects_with_placeholder(
    effects: &[BlipEffect],
    theme: &Theme,
    reference: Option<&StyleReference>,
) -> Vec<ImageEffect> {
    let rgba = |color: Option<&ColorValue>| {
        let color = color?;
        let substituted =
            reference.and_then(|reference| style_reference_color(color, reference, theme));
        resolve_color_value_to_rgba_hex(Some(substituted.as_ref().unwrap_or(color)), Some(theme))
    };
    effects
        .iter()
        .filter_map(|effect| match effect {
            BlipEffect::BiLevel { threshold } => Some(ImageEffect::BiLevel {
                threshold: (*threshold as f32).clamp(0.0, 1.0),
            }),
            BlipEffect::Grayscale => Some(ImageEffect::Grayscale),
            BlipEffect::Alpha { amount } => Some(ImageEffect::Alpha {
                amount: *amount as f32,
            }),
            BlipEffect::Luminance {
                brightness,
                contrast,
            } => Some(ImageEffect::Luminance {
                brightness: (*brightness as f32).clamp(-1.0, 1.0),
                contrast: (*contrast as f32).clamp(-1.0, 1.0),
            }),
            BlipEffect::Duotone { shadow, highlight } => Some(ImageEffect::Duotone {
                shadow: rgba(shadow.as_ref())?,
                highlight: rgba(highlight.as_ref())?,
            }),
            BlipEffect::ColorChange {
                from,
                to,
                use_alpha,
            } => Some(ImageEffect::ColorChange {
                from: rgba(from.as_ref())?,
                to: rgba(to.as_ref())?,
                use_alpha: *use_alpha,
            }),
        })
        .collect()
}

/// A fill or stroke colour, widened to `#RRGGBBAA` only when it is actually translucent.
fn resolve_paint_color(color: Option<&ColorValue>, theme: &Theme) -> Option<String> {
    let rgba = resolve_color_value_to_rgba_hex(color, Some(theme))?;
    match rgba.strip_suffix("FF") {
        Some(opaque) if rgba.len() == 9 => Some(opaque.to_owned()),
        _ => Some(rgba),
    }
}

fn paint(fill: &ShapeFill, theme: &Theme) -> Option<Paint> {
    if fill.fill_type == "none" || fill.pattern.is_some() {
        return None;
    }
    if let Some(paint) = fill
        .gradient
        .as_ref()
        .and_then(|gradient| gradient_paint(gradient, theme))
    {
        return Some(paint);
    }
    resolve_paint_color(fill.color.as_ref(), theme).map(|color| Paint::Solid { color })
}

fn shape_style_color(shape: Option<&ShapeNode>) -> Option<&ColorValue> {
    match shape? {
        ShapeNode::Shape(shape) => shape.style.as_ref()?.font_color.as_ref(),
        _ => None,
    }
}

fn line_end(end: Option<&LineEnd>, stroke_width: f32) -> Option<StrokeEnd> {
    let end = end.filter(|end| end.end_type != "none")?;
    let base = stroke_width.max(LINE_END_MIN_BASE_PX);
    Some(StrokeEnd {
        kind: end.end_type.clone(),
        width: base * line_end_width(&end.end_type, end.width.as_deref()),
        length: base * line_end_scale(end.length.as_deref()),
    })
}

// An open arrow is wider than the filled ends.
fn line_end_width(kind: &str, size: Option<&str>) -> f32 {
    match (kind, size) {
        ("arrow", Some("sm")) => 2.1,
        ("arrow", Some("lg")) => 5.0,
        ("arrow", _) => 3.5,
        _ => line_end_scale(size),
    }
}

fn line_end_scale(size: Option<&str>) -> f32 {
    match size {
        Some("sm") => 1.8,
        Some("lg") => 5.0,
        _ => 3.0,
    }
}

/// `a:outerShdw` in surface pixels, or `None` when it would paint nothing.
fn shadow(
    effects: &ShapeEffects,
    theme: &Theme,
    space: Space,
    rect: PxRect,
    rotation_deg: f32,
    flip_h: bool,
    flip_v: bool,
) -> Option<Shadow> {
    let outer = effects.outer_shadow.as_ref()?;
    let color = resolve_paint_color(outer.color.as_ref(), theme)?;
    if color.len() == 9 && color.ends_with("00") {
        return None;
    }
    let direction = (outer.direction as f64 / ANGLE_UNITS_PER_DEGREE).to_radians();
    let distance = outer.distance as f64;
    let mut dx = (distance * fmath::cos(direction)) as f32 * space.scale_x;
    let mut dy = (distance * fmath::sin(direction)) as f32 * space.scale_y;
    if outer.rotate_with_shape {
        dx *= if flip_h { -1.0 } else { 1.0 };
        dy *= if flip_v { -1.0 } else { 1.0 };
        let (sin, cos) = fmath::sin_cosf(rotation_deg.to_radians());
        (dx, dy) = (cos * dx - sin * dy, sin * dx + cos * dy);
    }
    // Scaling happens about the surface origin, so the anchor `algn` names travels in the
    // offset: a point scaled about A lands at s * p + A * (1 - s).
    let scale_x = safe_scale(outer.scale_x as f32);
    let scale_y = safe_scale(outer.scale_y as f32);
    if scale_x == 0.0 || scale_y == 0.0 {
        return None;
    }
    let (anchor_x, anchor_y) = shadow_anchor(&outer.alignment, rect);
    Some(Shadow {
        paths: Vec::new(),
        color,
        blur: safe_geometry(outer.blur_radius as f32 * (space.scale_x + space.scale_y) / 2.0),
        dx: safe_geometry(dx + anchor_x * (1.0 - scale_x)),
        dy: safe_geometry(dy + anchor_y * (1.0 - scale_y)),
        scale_x,
        scale_y,
    })
}

fn safe_scale(value: f32) -> f32 {
    if value.is_finite() { value } else { 1.0 }
}

/// The point of `rect` that `a:algn` keeps fixed when the shadow is scaled.
fn shadow_anchor(alignment: &str, rect: PxRect) -> (f32, f32) {
    let x = match alignment {
        "tl" | "l" | "bl" => rect.x,
        "tr" | "r" | "br" => rect.x + rect.w,
        _ => rect.x + rect.w / 2.0,
    };
    let y = match alignment {
        "tl" | "t" | "tr" => rect.y,
        "l" | "ctr" | "r" => rect.y + rect.h / 2.0,
        _ => rect.y + rect.h,
    };
    (x, y)
}

fn gradient_paint(gradient: &GradientFill, theme: &Theme) -> Option<Paint> {
    let gradient_type = match gradient.gradient_type.as_str() {
        "radial" => GradientType::Radial,
        "rectangular" => GradientType::Rectangular,
        "path" => GradientType::Path,
        _ => GradientType::Linear,
    };
    let mut stops = gradient
        .stops
        .iter()
        .filter_map(|stop| {
            Some(GradientStop {
                position: (stop.position as f32 / 100_000.0).clamp(0.0, 1.0),
                color: resolve_paint_color(Some(&stop.color), theme)?,
            })
        })
        .collect::<Vec<_>>();
    stops.sort_by(|left, right| {
        left.position
            .partial_cmp(&right.position)
            .unwrap_or_else(|| left.position.total_cmp(&right.position))
    });
    if stops.is_empty() {
        return None;
    }
    Some(Paint::Gradient {
        gradient_type,
        angle_deg: gradient.angle.map(|value| value as f32),
        stops,
    })
}

fn stroke(outline: &ShapeOutline, theme: &Theme) -> Option<Stroke> {
    let solid = resolve_paint_color(outline.color.as_ref(), theme);
    let paint = match &solid {
        Some(_) => None,
        None => outline
            .gradient
            .as_ref()
            .and_then(|gradient| gradient_paint(gradient, theme)),
    };
    let color = match (&solid, &paint) {
        (Some(color), _) => color.clone(),
        (None, Some(Paint::Gradient { stops, .. })) => stops.first()?.color.clone(),
        (None, Some(Paint::Solid { color })) => color.clone(),
        (None, None) => return None,
    };
    let width = outline
        .width
        .filter(|width| width.is_finite() && *width >= 0.0)
        .map(|width| width as f32 / EMU_PER_CSS_PIXEL)
        .unwrap_or(1.0);
    let dash_style = outline
        .style
        .as_deref()
        .filter(|style| *style != "solid")
        .map(str::to_owned);
    Some(Stroke {
        join: outline.join.clone(),
        color,
        width,
        dashed: dash_style.is_some(),
        dash_style,
        paint,
        head_end: line_end(outline.head_end.as_ref(), width),
        tail_end: line_end(outline.tail_end.as_ref(), width),
    })
}

/// Looks up a snapshot picture's parsed source.
fn picture_source(shape: Option<&ShapeNode>) -> Option<&Picture> {
    match shape? {
        ShapeNode::Picture(picture) => Some(picture),
        _ => None,
    }
}

/// A picture's part path, or a marker resolving to its unsaved pending bytes.
fn picture_asset_id(shape: &ShapeSnapshot) -> Option<String> {
    shape.media_part_path.clone().or_else(|| {
        shape
            .pending_media
            .as_ref()
            .map(|_| format!("pending-media:{}", shape.id))
    })
}

/// Discards empty source rectangles.
fn image_crop(crop: &PictureCrop) -> ImageCrop {
    let fraction = |value: i32| (value as f32 / 100_000.0).min(1.0);
    let cropped = ImageCrop {
        left: fraction(crop.left),
        top: fraction(crop.top),
        right: fraction(crop.right),
        bottom: fraction(crop.bottom),
    };
    let (kept_x, kept_y) = cropped.kept();
    if kept_x <= 0.0 || kept_y <= 0.0 {
        ImageCrop::default()
    } else {
        cropped
    }
}

#[derive(Default)]
struct PictureMask {
    path: Option<Vec<GeometryPathCommand>>,
    outline_path: Option<Vec<GeometryPathCommand>>,
    empty: bool,
    geometry_fallback: bool,
}

fn picture_mask(picture: &Picture, rect: PxRect) -> PictureMask {
    if picture.geometry.is_empty() || picture.geometry == "rect" || rect.h <= 0.0 {
        return PictureMask::default();
    }
    if picture.geometry == "custom" && !picture.paths.is_empty() {
        let path: Vec<_> = picture
            .paths
            .iter()
            .filter(|path| !path.no_fill)
            .flat_map(|path| path.commands.iter().cloned())
            .collect();
        let outline_path = picture
            .paths
            .iter()
            .any(|path| path.no_fill || path.no_stroke)
            .then(|| {
                picture
                    .paths
                    .iter()
                    .filter(|path| !path.no_stroke)
                    .flat_map(|path| path.commands.iter().cloned())
                    .collect()
            });
        return PictureMask {
            empty: path.is_empty(),
            path: (!path.is_empty()).then_some(path),
            outline_path,
            geometry_fallback: false,
        };
    }
    let (path, geometry_fallback) = geometry_path_with_fallback(
        &picture.geometry,
        &picture.adjust_values,
        f64::from(rect.w) / f64::from(rect.h),
    );
    PictureMask {
        path: (!path.is_empty()).then_some(path),
        geometry_fallback,
        ..PictureMask::default()
    }
}

fn node_use_bg_fill(node: Option<&ShapeNode>) -> bool {
    matches!(node, Some(ShapeNode::Shape(shape)) if shape.use_bg_fill)
}

fn slide_background_path(
    path: &[GeometryPathCommand],
    placement: Affine,
    slide_width: f32,
    slide_height: f32,
) -> Vec<GeometryPathCommand> {
    if slide_width <= 0.0 || slide_height <= 0.0 {
        return path.to_vec();
    }
    let map = |x: f64, y: f64| {
        let (x, y) = placement.point(x, y);
        (x / f64::from(slide_width), y / f64::from(slide_height))
    };
    path.iter()
        .map(|command| match *command {
            GeometryPathCommand::Move { x, y } => {
                let (x, y) = map(x, y);
                GeometryPathCommand::Move { x, y }
            }
            GeometryPathCommand::Line { x, y } => {
                let (x, y) = map(x, y);
                GeometryPathCommand::Line { x, y }
            }
            GeometryPathCommand::Quad { cpx, cpy, x, y } => {
                let (cpx, cpy) = map(cpx, cpy);
                let (x, y) = map(x, y);
                GeometryPathCommand::Quad { cpx, cpy, x, y }
            }
            GeometryPathCommand::Cubic {
                cp1x,
                cp1y,
                cp2x,
                cp2y,
                x,
                y,
            } => {
                let (cp1x, cp1y) = map(cp1x, cp1y);
                let (cp2x, cp2y) = map(cp2x, cp2y);
                let (x, y) = map(x, y);
                GeometryPathCommand::Cubic {
                    cp1x,
                    cp1y,
                    cp2x,
                    cp2y,
                    x,
                    y,
                }
            }
            GeometryPathCommand::Close => GeometryPathCommand::Close,
        })
        .collect()
}

fn custom_paths(shape: Option<&ShapeNode>) -> &[CustomGeometryPath] {
    match shape {
        Some(ShapeNode::Shape(shape)) => &shape.paths,
        _ => &[],
    }
}

/// Looks up the blip behind a snapshot shape's picture fill.
fn picture_fill<'a>(nodes: &[Option<&'a ShapeNode>]) -> Option<&'a PictureFill> {
    match nodes
        .iter()
        .flatten()
        .find(|node| node_fill(node).is_some())?
    {
        ShapeNode::Shape(shape) => shape.picture_fill.as_deref(),
        _ => None,
    }
}

/// Redraws a picture-filled shape as an image masked by the shape's own outline.
fn picture_filled(
    primitive: Primitive,
    picture: Option<&PictureFill>,
    dpi: Option<f32>,
    theme: &Theme,
) -> Primitive {
    let Some(picture) = picture else {
        return primitive;
    };
    match primitive {
        Primitive::Shape {
            object_id,
            shape_id,
            name,
            x,
            y,
            w,
            h,
            geometry,
            path,
            geometry_fallback,
            stroke,
            shadow,
            transform,
            ..
        } => {
            let tile = picture_fill_tile(picture, dpi);
            let (crop, destination) = picture_fill_crop(picture).placement(x, y, w, h);
            let destination = if tile.is_some() { None } else { destination };
            Primitive::Image {
                object_id,
                shape_id,
                name,
                x,
                y,
                w,
                h,
                asset_id: picture.media_part_path.clone(),
                effects: image_effects(&picture.effects, theme),
                crop,
                destination,
                tile,
                path: (geometry != "rect").then_some(path),
                geometry_fallback,
                stroke,
                shadow,
                transform,
            }
        }
        other => other,
    }
}

fn cell_picture_filled(
    mut primitive: Primitive,
    picture: Option<&PictureFill>,
    dpi: Option<f32>,
    theme: &Theme,
) -> Primitive {
    if let Some(picture) = picture.filter(|picture| picture.tile.is_none())
        && let Primitive::Shape { x, y, w, h, .. } = &mut primitive
    {
        let inset = |value: i32| value.max(0) as f32 / 100_000.0;
        let left = inset(picture.fill_rect.left);
        let top = inset(picture.fill_rect.top);
        let right = inset(picture.fill_rect.right);
        let bottom = inset(picture.fill_rect.bottom);
        *x += *w * left;
        *y += *h * top;
        *w *= (1.0 - left - right).max(0.0);
        *h *= (1.0 - top - bottom).max(0.0);
    }
    picture_filled(primitive, picture, dpi, theme)
}

/// Folds `a:srcRect` and the `a:stretch/a:fillRect` band into source fractions.
/// Insets that letterbox the image rather than crop it stretch to the box instead.
fn picture_fill_crop(picture: &PictureFill) -> ImageCrop {
    let source = image_crop(&picture.crop);
    let (kept_x, kept_y) = source.kept();
    let band = |near: i32, far: i32| {
        let (near, far) = (near as f32 / 100_000.0, far as f32 / 100_000.0);
        let span = 1.0 - near - far;
        if span <= 0.0 {
            return (0.0, 0.0);
        }
        ((-near).max(0.0) / span, (-far).max(0.0) / span)
    };
    let (left, right) = band(picture.fill_rect.left, picture.fill_rect.right);
    let (top, bottom) = band(picture.fill_rect.top, picture.fill_rect.bottom);
    let cropped = ImageCrop {
        left: source.left + left * kept_x,
        top: source.top + top * kept_y,
        right: source.right + right * kept_x,
        bottom: source.bottom + bottom * kept_y,
    };
    let (kept_x, kept_y) = cropped.kept();
    if kept_x <= 0.0 || kept_y <= 0.0 {
        source
    } else {
        cropped
    }
}

fn geometry_path(
    geometry: &str,
    adjustments: &BTreeMap<String, f64>,
    aspect_ratio: f64,
) -> Vec<exav_office_base::ooxml_drawingml::GeometryPathCommand> {
    geometry_path_with_fallback(geometry, adjustments, aspect_ratio).0
}

fn geometry_path_with_fallback(
    geometry: &str,
    adjustments: &BTreeMap<String, f64>,
    aspect_ratio: f64,
) -> (Vec<exav_office_base::ooxml_drawingml::GeometryPathCommand>, bool) {
    let adjustments = adjustments
        .iter()
        .map(|(name, value)| (name.clone(), *value))
        .collect();
    match exav_office_base::ooxml_drawingml::connector_geometry_for_rendering(geometry, &adjustments)
        .or_else(|| preset_geometry_to_path(geometry, &adjustments, aspect_ratio))
    {
        Some(path) => (path, false),
        None => (
            preset_geometry_to_path("rect", &HashMap::new(), aspect_ratio).unwrap_or_default(),
            true,
        ),
    }
}

fn graphic_label(graphic: Option<&GraphicFrameData>) -> Option<String> {
    match graphic {
        Some(GraphicFrameData::Table { .. }) => Some("Table".to_owned()),
        Some(GraphicFrameData::Chart { .. }) => Some("Chart".to_owned()),
        Some(GraphicFrameData::Diagram { .. }) => Some("Diagram".to_owned()),
        Some(GraphicFrameData::Unknown { .. }) | None => None,
    }
}

/// A tile repeats at the picture's own printed size, which is its pixels over
/// its own resolution — PowerPoint reads the density the file declares, so a
/// 75 dpi bitmap tiles 28% larger than the 96 dpi the canvas assumes.
fn picture_fill_tile(picture: &PictureFill, dpi: Option<f32>) -> Option<ImageTile> {
    let density = dpi
        .filter(|value| value.is_finite() && *value > 1.0)
        .map_or(1.0, |value| 96.0 / value);
    picture.tile.map(|tile| ImageTile {
        scale_x: tile.scale_x as f32 * density,
        scale_y: tile.scale_y as f32 * density,
    })
}

/// The resolution a PNG or JPEG declares, in dots per inch. `None` where the
/// file names none, which reads as the 96 dpi a canvas assumes.
fn image_dpi(bytes: &[u8]) -> Option<f32> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        let mut offset = 8;
        while offset + 8 <= bytes.len() {
            let length = u32::from_be_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
            let kind = &bytes[offset + 4..offset + 8];
            if kind == b"pHYs" && length >= 9 && offset + 8 + 9 <= bytes.len() {
                let body = &bytes[offset + 8..offset + 17];
                if body[8] != 1 {
                    return None;
                }
                let per_metre = u32::from_be_bytes(body[0..4].try_into().ok()?);
                return (per_metre > 0).then_some(per_metre as f32 * 0.0254);
            }
            if kind == b"IDAT" {
                return None;
            }
            offset = offset.checked_add(length)?.checked_add(12)?;
        }
        return None;
    }
    if !bytes.starts_with(&[0xFF, 0xD8]) {
        return None;
    }
    let mut offset = 2;
    while offset + 4 <= bytes.len() {
        if bytes[offset] != 0xFF {
            return None;
        }
        let marker = bytes[offset + 1];
        let length = u16::from_be_bytes(bytes[offset + 2..offset + 4].try_into().ok()?) as usize;
        if marker == 0xE0 && length >= 14 && offset + 2 + length <= bytes.len() {
            let body = &bytes[offset + 4..offset + 2 + length];
            let units = body[7];
            let x = u16::from_be_bytes(body[8..10].try_into().ok()?);
            return match (units, x) {
                (1, density) if density > 0 => Some(f32::from(density)),
                (2, density) if density > 0 => Some(f32::from(density) * 2.54),
                _ => None,
            };
        }
        offset = offset.checked_add(2)?.checked_add(length)?;
    }
    None
}

/// The rectangle a preset holds its text in. Most presets use the whole frame,
/// but a rounded box and an ellipse inset theirs so the text clears the curve —
/// the `a:rect` each preset declares, for the two the corpus writes text into.
fn geometry_text_inset(shape: Option<&ShapeNode>, rect: PxRect) -> (f32, f32) {
    let Some(ShapeNode::Shape(shape)) = shape else {
        return (0.0, 0.0);
    };
    preset_text_inset(
        &shape.geometry,
        shape.adjust_values.get("adj").copied(),
        rect.w,
        rect.h,
    )
    .unwrap_or((0.0, 0.0))
}

fn preset_text_inset(
    geometry: &str,
    adjust: Option<f64>,
    width: f32,
    height: f32,
) -> Option<(f32, f32)> {
    const DIAGONAL: f32 = std::f32::consts::FRAC_1_SQRT_2;
    match geometry {
        "roundRect" | "round1Rect" | "round2SameRect" | "round2DiagRect" => {
            let adjust = adjust.unwrap_or(16_667.0).clamp(0.0, 50_000.0) as f32 / 100_000.0;
            let inset = width.min(height) * adjust * (1.0 - DIAGONAL);
            Some((inset, inset))
        }
        "ellipse" => Some((
            width * (1.0 - DIAGONAL) / 2.0,
            height * (1.0 - DIAGONAL) / 2.0,
        )),
        _ => None,
    }
}

fn parse_align(value: Option<&str>) -> TextAlign {
    match value {
        Some("ctr") => TextAlign::Center,
        Some("r") => TextAlign::Right,
        Some("just") | Some("justLow") | Some("dist") | Some("thaiDist") => TextAlign::Justify,
        _ => TextAlign::Left,
    }
}

fn is_full_justification(value: Option<&str>) -> bool {
    value == Some("just")
}

fn rect_covering_text(rect: PxRect, text: Option<&TextHit>) -> PxRect {
    let Some(text) = text.filter(|text| text.overflow) else {
        return rect;
    };
    let rect = text.rect;
    let (mut left, mut right) = (rect.x, rect.x + rect.w);
    let (mut top, mut bottom) = (rect.y, rect.y + rect.h);
    for line in &text.lines {
        left = left.min(line.x);
        right = right.max(line.x + line.width);
        top = top.min(line.y);
        bottom = bottom.max(line.y + line.height);
        for run in &line.runs {
            left = left.min(run.x);
            right = right.max(run.x + run.width);
        }
    }
    PxRect {
        x: left,
        y: top,
        w: (right - left).max(rect.w),
        h: (bottom - top).max(rect.h),
    }
}

const TRANSPARENT: &str = "#00000000";

/// Whether the `buFont` a deck names can draw `marker`. PowerPoint paints no
/// marker when that font lacks the character, where a browser would borrow
/// another font's glyph; it is judged only when the host registered a face for
/// that family, and never for a symbol font, whose slots are translated first.
fn bullet_font_draws(
    renderer: &SlideRenderer,
    theme: &Theme,
    font: Option<&BulletFont>,
    face: FontId,
    marker: &str,
) -> bool {
    let Some(BulletFont::Typeface(typeface)) = font else {
        return true;
    };
    let family = if typeface.starts_with('+') {
        resolve_theme_font_ref(Some(theme), typeface)
    } else {
        typeface.clone()
    };
    if exav_office_base::ooxml_text::SymbolFont::named(&family).is_some() || !renderer.has_face_for(&family) {
        return true;
    }
    let requested = normalize_family(&family);
    let substitute = renderer
        .fonts
        .declared_families(face)
        .is_ok_and(|declared| {
            !declared.is_empty()
                && declared
                    .iter()
                    .all(|name| normalize_family(name) != requested)
        });
    marker
        .chars()
        .filter(|character| !character.is_whitespace())
        .filter(|character| !substitute || is_private_use(*character))
        .all(|character| renderer.fonts.covers(face, character).unwrap_or(true))
}

fn is_private_use(character: char) -> bool {
    matches!(character as u32, 0xe000..=0xf8ff | 0xf_0000..=0x10_ffff)
}

/// A `buFont` symbol face reaches its glyphs by font position, so `buChar`
/// names a slot rather than the character to draw. Checked against
/// PowerPoint's own render of the corpus: Wingdings `§` draws a small filled
/// square, Wingdings 3's `U+F075` a solid right-pointing triangle.
fn symbol_bullet(marker: &str, font: Option<&BulletFont>, theme: &Theme) -> String {
    let Some(BulletFont::Typeface(typeface)) = font else {
        return marker.to_owned();
    };
    let typeface = if typeface.starts_with('+') {
        resolve_theme_font_ref(Some(theme), typeface)
    } else {
        typeface.clone()
    };
    let Some(font) = exav_office_base::ooxml_text::SymbolFont::named(&typeface) else {
        return marker.to_owned();
    };
    marker
        .chars()
        .map(|character| font.substitute(character).unwrap_or(character))
        .collect()
}

fn normalize_family(value: &str) -> String {
    value.trim().to_lowercase()
}

fn valid_color(value: &str) -> bool {
    let hex = value.strip_prefix('#').unwrap_or(value);
    (hex.len() == 6 || hex.len() == 8 && value.starts_with('#'))
        && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn points_to_px(value: f32) -> f32 {
    value * 96.0 / 72.0
}

fn emu_to_px(value: i64) -> f32 {
    safe_geometry(value as f32 / EMU_PER_CSS_PIXEL)
}

/// A slide's page box is a whole number of points, the unit PowerPoint
/// exports and prints it in, so the extent snaps there before the px scale.
/// a slide is white paper, so a background the deck made fully transparent is
/// not a hole onto whatever is behind it.
fn is_invisible(paint: &Paint) -> bool {
    fn clear(color: &str) -> bool {
        color.len() == 9 && color.as_bytes()[7..] == *b"00"
    }
    match paint {
        Paint::Solid { color } => clear(color),
        Paint::Gradient { stops, .. } => !stops.is_empty() && stops.iter().all(|s| clear(&s.color)),
    }
}

fn slide_extent_px(value: i64) -> f32 {
    safe_geometry(((value as f64 / EMU_PER_POINT).round() * CSS_PIXELS_PER_POINT) as f32)
}

fn safe_geometry(value: f32) -> f32 {
    if value.is_finite() {
        value.clamp(-1.0e12, 1.0e12)
    } else {
        0.0
    }
}

fn utf16_len(value: &str) -> u32 {
    value.encode_utf16().count() as u32
}

fn split_coverage_pieces(
    run: ResolvedRun,
    pieces: Vec<(usize, Option<FontFace>)>,
    out: &mut Vec<ResolvedRun>,
) {
    if let [(0, None)] = pieces.as_slice() {
        out.push(run);
        return;
    }
    let mut offset = run.start;
    for (position, (start, face)) in pieces.iter().enumerate() {
        let end = pieces
            .get(position + 1)
            .map_or(run.text.len(), |(next, _)| *next);
        let text = &run.text[*start..end];
        let mut style = run.style.clone();
        if let Some(face) = face {
            style.family = face.family.clone();
            style.face = face.clone();
        }
        out.push(ResolvedRun {
            text: text.to_owned(),
            start: offset,
            style,
        });
        offset += utf16_len(text);
    }
}

#[cfg(any(not(any()), any()))]
#[path = "native.rs"]
mod native;
