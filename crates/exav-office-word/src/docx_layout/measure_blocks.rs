// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::cell::RefCell;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use exav_office_base::ooxml_text::measure::{FontChainDependencies, FontChains};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use unicode_segmentation::UnicodeSegmentation;

use crate::docx_layout::cell_layout::{nested_table_float_offset, nested_table_horizontal_offset};
use crate::docx_layout::display_list::{ShapeStrokeIn, shape_text_insets};
use crate::docx_layout::floating_objects::{MIN_WRAP_SEGMENT_WIDTH, table_wrap_gaps};
use crate::docx_layout::paragraph_spacing::contextual_spacing_suppression;
use crate::docx_layout::table_grid::{
    ResolvedGridCell, content_sized_columns, count_table_columns, fits_columns_to_words,
    grow_content_sized_columns, has_unknown_content_widths, legacy_preferred_width_px,
    preferred_width_px, resolve_cell_grid,
    resolve_content_fitted_column_widths_with_percentage_basis, table_percentage_basis,
    widen_columns_to_minimums,
};
use crate::docx_layout::types::{
    BlockExtent, BlockId, ChartExtent, ColumnLayout, FloatingTablePosition, ImageExtent,
    ImageRunPosition, LayoutBlock, MeasuredBlock, ParagraphBlock, ParagraphExtent,
    ParagraphSpacing, Run, SectionBreakType, ShapeBlock, ShapeExtent, TableBlock, TableCellExtent,
    TableExtent, TableRowExtent, TextBoxBlock, TextBoxExtent, TypesetBidiSlice,
    TypesetClusterAdvance, TypesetRow, TypesetRowSegment, TypesetRunAdvance,
};
use exav_office_base::ooxml_text::{FontSlotUse, LineBox, LineSpacingRule, apply_spacing_rule};

const DEFAULT_CELL_PADDING_X: f64 = 7.0;
const DEFAULT_CELL_PADDING_Y: f64 = 0.0;
/// Zones one anchor frame may accumulate, matching the measurement layer's cap.
const MAX_ACTIVE_ZONES: usize = 200;

/// A shape the lowering placed by anchor rather than in the flow; an `inline`
/// wrap keeps it in the flow, as the bridge's `anchored_shape` decides.
fn anchored_shape(shape: &ShapeBlock) -> bool {
    shape.position.is_some()
        || shape
            .wrap_type
            .as_deref()
            .is_some_and(|wrap_type| wrap_type != "inline")
}

#[derive(Default)]
struct InlineShapeDependencies {
    entries: HashMap<Vec<u8>, FontChainDependencies, foldhash::fast::RandomState>,
    retained_bytes: usize,
}

impl InlineShapeDependencies {
    fn replay(&self, key: &[u8], chains: FontChains<'_>) -> bool {
        let Some(dependencies) = self.entries.get(key) else {
            return false;
        };
        if !dependencies.matches(chains) {
            return false;
        }
        dependencies.record();
        true
    }

    fn insert(&mut self, key: Vec<u8>, dependencies: FontChainDependencies) {
        if let Some(previous) = self.entries.remove(&key) {
            self.retained_bytes -= key.len() + previous.retained_bytes();
        }
        let weight = key.len() + dependencies.retained_bytes();
        if weight > MAX_EXTENT_CACHE_KEY_BYTES {
            return;
        }
        if self.entries.len() >= MAX_EXTENT_CACHE_ENTRIES
            || self.retained_bytes + weight > MAX_EXTENT_CACHE_KEY_BYTES
        {
            *self = Self::default();
        }
        self.retained_bytes += weight;
        self.entries.insert(key, dependencies);
    }
}

thread_local! {
    static INLINE_SHAPE_DEPENDENCIES: RefCell<InlineShapeDependencies> =
        RefCell::new(InlineShapeDependencies::default());
}

fn inline_shape_dependency_key(
    shape: &ShapeBlock,
    config: &MeasurementConfig,
    in_table_cell: bool,
) -> Option<Vec<u8>> {
    let mut key = Vec::new();
    crate::docx_layout::extent_key::encode(
        &mut key,
        &(
            shape,
            &config.defaults,
            &config.compat,
            config.authoritative_shaping,
            in_table_cell,
            crate::docx_layout::measure_font_cache_identity(&config.font_chains),
        ),
    )
    .ok()?;
    (key.len() <= MAX_EXTENT_KEY_BYTES).then_some(key)
}

fn measure_inline_shape_text(
    paragraph: &mut ParagraphBlock,
    config: &MeasurementConfig,
    in_table_cell: bool,
) -> Result<(), String> {
    for run in &mut paragraph.runs {
        let Run::Image(image) = run else {
            continue;
        };
        let Some(shape) = &mut image.inline_shape else {
            continue;
        };
        if shape.inner_text.as_ref().is_none_or(Vec::is_empty)
            && shape.nested_sequences.is_empty()
            && shape.children.is_empty()
        {
            shape.inner_measures = None;
            continue;
        }
        if let Some(key) = inline_shape_dependency_key(shape, config, in_table_cell)
            && INLINE_SHAPE_DEPENDENCIES.with(|cache| {
                cache
                    .borrow()
                    .replay(&key, FontChains::BTree(&config.font_chains))
            })
        {
            continue;
        }
        let (result, dependencies) =
            FontChainDependencies::capture(|| measure_shape(shape, config, in_table_cell));
        result?;
        if let Some(key) = inline_shape_dependency_key(shape, config, in_table_cell) {
            INLINE_SHAPE_DEPENDENCIES.with(|cache| cache.borrow_mut().insert(key, dependencies));
        }
    }
    Ok(())
}

/// An image run measurement skips as a float: it takes no room on the line.
fn floats_off_the_line(image: &crate::docx_layout::types::ImageRun) -> bool {
    image.position.is_some()
        && (image.display_mode.as_deref() == Some("float")
            || matches!(
                image.wrap_type.as_deref(),
                Some("square" | "tight" | "through")
            ))
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FloatStrip {
    pub(crate) left_offset: f64,
    pub(crate) available_width: f64,
}

#[derive(Clone, Debug)]
pub(crate) struct FloatingZone {
    pub(crate) left_margin: f64,
    pub(crate) right_margin: f64,
    pub(crate) top_y: f64,
    pub(crate) bottom_y: f64,
    /// Usable strips when the float sits inside the text column and text runs
    /// past it on both sides; empty means the side margins describe the zone.
    pub(crate) segments: Vec<FloatStrip>,
    pub(crate) full_width_block: bool,
}

#[derive(Clone, Debug)]
struct AnchoredFloatingZone {
    zone: FloatingZone,
    anchor_block_index: usize,
    margin_relative: bool,
}

#[derive(Clone, Debug)]
pub struct FloatPageGeometry {
    pub page_width: f64,
    pub margin_left: f64,
    pub page_height: f64,
    pub margin_top: f64,
    pub content_height: f64,
}

/// Float widths selected once for the complete document.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FloatWidthPolicy {
    FirstBlock,
    PerBlock,
}

impl FloatWidthPolicy {
    pub fn for_document<'a>(blocks: impl IntoIterator<Item = &'a LayoutBlock>) -> Self {
        if blocks.into_iter().any(|block| {
            matches!(block, LayoutBlock::SectionBreak(section) if section.is_self_describing())
        }) {
            Self::PerBlock
        } else {
            Self::FirstBlock
        }
    }

    fn resolve(self, default_width: f64, block_width: Option<f64>) -> f64 {
        match self {
            Self::FirstBlock => default_width,
            Self::PerBlock => block_width.unwrap_or(default_width),
        }
    }
}

const MAX_COLUMN_ZONE_Y: f64 = 10_000_000.0;

/// Paragraph-relative column slots selected by pagination.
#[derive(Clone, Debug, PartialEq)]
pub struct ColumnWidthBand {
    pub top: f64,
    pub bottom: f64,
    pub width: f64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MeasurementConfig {
    #[serde(default)]
    pub font_chains: BTreeMap<String, Vec<u32>>,
    #[serde(default)]
    pub defaults: Value,
    #[serde(default)]
    pub compat: Value,
    #[serde(default = "default_true")]
    pub authoritative_shaping: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FontRequirement {
    pub key: String,
    pub family: String,
    pub bold: bool,
    pub italic: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<String>,
    #[serde(
        rename = "characterBits",
        skip_serializing_if = "FontCharacters::is_empty"
    )]
    pub characters: FontCharacters,
    /// Text runs that draw with this family and style.
    #[serde(skip_serializing_if = "is_zero_runs")]
    pub runs: u32,
}

fn is_zero_runs(runs: &u32) -> bool {
    *runs == 0
}

#[derive(Clone, Debug)]
pub struct FontCharacters([u32; 64]);

impl Default for FontCharacters {
    fn default() -> Self {
        Self([0; 64])
    }
}

impl FontCharacters {
    fn is_empty(&self) -> bool {
        self.0.iter().all(|&word| word == 0)
    }

    fn insert(&mut self, ch: char) {
        if let Some(index) = exav_office_base::ooxml_text::font_store::base_latin_character_index(ch) {
            self.0[index / 32] |= 1 << (index % 32);
        }
    }

    fn extend(&mut self, other: &Self) {
        for (word, added) in self.0.iter_mut().zip(other.0) {
            *word |= added;
        }
    }

}

impl Serialize for FontCharacters {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let length = self
            .0
            .iter()
            .rposition(|&word| word != 0)
            .map_or(0, |index| index + 1);
        let mut bits = String::with_capacity(length * 8);
        for word in &self.0[..length] {
            write!(bits, "{word:08x}").unwrap();
        }
        serializer.serialize_str(&bits)
    }
}

/// The first family of a CSS family list, unquoted: the family a painter keys
/// a font shorthand by.
pub fn css_primary_family(families: &str) -> &str {
    let mut quote = None;
    let mut first = families;
    for (index, character) in families.char_indices() {
        match character {
            '\'' | '"' if quote == Some(character) => quote = None,
            '\'' | '"' if quote.is_none() => quote = Some(character),
            ',' if quote.is_none() => {
                first = &families[..index];
                break;
            }
            _ => {}
        }
    }
    first.trim().trim_matches(['\'', '"']).trim()
}

/// Gathers the fonts of several block runs (a document's body, headers, footers
/// and notes) and keeps, once all are in, those measurement can reach, each with
/// the scripts of every run naming it in order, so dropping an unused slot keeps
/// fallback order.
#[derive(Default)]
pub struct FontRequirementCollector {
    named: BTreeMap<String, FontRequirement>,
    implicit: BTreeMap<String, FontRequirement>,
    used: HashSet<String>,
    preferred_cjk: Option<&'static str>,
    chart_families: HashSet<String>,
    runs: HashMap<String, u32>,
}

/// Distinct families charts may add to a document's requirements. Past it a page
/// painting another chart font fails alone when rasterized, where resolving
/// every font a hostile chart names could fail the whole document's layout.
const MAX_CHART_FONT_FAMILIES: usize = 64;

impl FontRequirementCollector {
    /// Puts the CJK script of the document's default East Asian language
    /// (`w:docDefaults` `w:lang/@w:eastAsia`) first among the CJK scripts a
    /// family gathers across paragraphs, so a stray paragraph of another CJK
    /// script does not give the document's own Han text its glyph forms. A
    /// document that names no CJK language prefers Simplified, the bucket Han
    /// without a language falls to.
    pub fn prefer_east_asian_language(&mut self, language: Option<&str>) {
        self.preferred_cjk = Some(
            language
                .and_then(exav_office_base::ooxml_text::han_script_for_language)
                .unwrap_or("cjk-sc"),
        );
    }

    /// Adds the fonts `blocks` need, as [`collect_font_requirements`] does.
    pub fn collect<'a>(
        &mut self,
        blocks: impl IntoIterator<Item = &'a LayoutBlock>,
        default_family: &str,
    ) {
        for block in blocks {
            self.collect_measured([block], default_family);
            self.collect_charts(block);
        }
    }

    /// Adds the fonts `blocks` measure text with, as
    /// [`collect_measured_font_requirements`] does.
    pub fn collect_measured<'a>(
        &mut self,
        blocks: impl IntoIterator<Item = &'a LayoutBlock>,
        default_family: &str,
    ) {
        for block in blocks {
            walk_paragraphs(std::slice::from_ref(block), &mut |paragraph| {
                let scripts = paragraph_scripts(paragraph);
                collect_paragraph_font_requirements(paragraph, &scripts, default_family, self);
            });
        }
    }

    fn collect_charts(&mut self, block: &LayoutBlock) {
        walk_charts(std::slice::from_ref(block), &mut |chart| {
            self.collect_chart(chart);
        });
    }

    /// Every style chart text can resolve to: a chart's own and inherited
    /// `c:txPr` combine per field, and its default title is bold.
    fn collect_chart(&mut self, chart: &Value) {
        let mut text = ChartFontText::default();
        text.gather(chart, true);
        let scripts = exav_office_base::ooxml_text::paragraph_scripts_with_languages(
            text.strings.iter().map(|string| (*string, None)),
            false,
        );
        let mut characters = FontCharacters::default();
        for ch in text.strings.iter().flat_map(|string| string.chars()) {
            characters.insert(ch);
        }
        let default = css_primary_family(exav_office_base::ooxml_drawingml::chart::CHART_FONT_FAMILY);
        let italics: &[bool] = if text.italic {
            &[false, true]
        } else {
            &[false]
        };
        for family in std::iter::once(default).chain(text.fonts) {
            if !self.chart_families.contains(family) {
                if self.chart_families.len() >= MAX_CHART_FONT_FAMILIES {
                    continue;
                }
                self.chart_families.insert(family.to_owned());
            }
            for bold in [false, true] {
                for &italic in italics {
                    self.name(family, bold, italic, &scripts, true);
                    self.characters(family, bold, italic, characters.clone());
                }
            }
        }
    }

    /// Adds the face a text watermark stretched to its shape box paints with.
    pub fn collect_watermark(&mut self, watermark: &Value) {
        if watermark["kind"] != "text" || watermark["box"].is_null() {
            return;
        }
        let Some(text) = watermark["text"].as_str().filter(|text| !text.is_empty()) else {
            return;
        };
        let family = watermark["font"]
            .as_str()
            .unwrap_or(crate::docx_layout::display_list::DEFAULT_FONT_FAMILY);
        let scripts =
            exav_office_base::ooxml_text::paragraph_scripts_with_languages(std::iter::once((text, None)), false);
        let mut characters = FontCharacters::default();
        for ch in text.chars() {
            characters.insert(ch);
        }
        self.name(family, false, false, &scripts, true);
        self.characters(family, false, false, characters);
    }

    /// Adds preview fonts and returns whether marker characters stay valid.
    pub fn collect_preview<'a>(
        &mut self,
        blocks: impl IntoIterator<Item = &'a LayoutBlock>,
        default_family: &str,
    ) -> bool {
        let blocks: Vec<&LayoutBlock> = blocks.into_iter().collect();
        let mut stable_markers = true;
        // A preview hiding the drawings that split a paragraph joins its segments.
        let mut segment_scripts = HashMap::<String, Vec<String>>::new();
        for block in &blocks {
            walk_paragraphs(std::slice::from_ref(*block), &mut |paragraph| {
                if let BlockId::Str(id) = &paragraph.id
                    && !id.is_empty()
                {
                    let scripts = segment_scripts.entry(id.clone()).or_default();
                    for script in paragraph_scripts_with_han_fallback(paragraph, true) {
                        if !scripts.contains(&script) {
                            scripts.push(script);
                        }
                    }
                }
            });
        }
        for block in blocks {
            self.collect_charts(block);
            walk_paragraphs(std::slice::from_ref(block), &mut |paragraph| {
                let scripts = match &paragraph.id {
                    BlockId::Str(id) if !id.is_empty() => segment_scripts[id].clone(),
                    _ => paragraph_scripts_with_han_fallback(paragraph, true),
                };
                collect_paragraph_font_requirements(paragraph, &scripts, default_family, self);
                let Some(attrs) = &paragraph.attrs else {
                    return;
                };
                stable_markers &= attrs.num_pr.is_none() || attrs.list_is_bullet == Some(true);
                if attrs.num_pr.is_none()
                    && attrs.list_marker.is_none()
                    && attrs.list_is_bullet.is_none()
                    && attrs.list_marker_hidden.is_none()
                    && attrs.list_marker_font_family.is_none()
                    && attrs.list_marker_font_size.is_none()
                    && attrs.list_marker_bold.is_none()
                    && attrs.list_marker_italic.is_none()
                    && attrs.list_marker_color.is_none()
                    && attrs.list_marker_suffix.is_none()
                    && attrs.list_marker_revision.is_none()
                {
                    return;
                }
                let default_family = attrs
                    .default_font_family
                    .as_deref()
                    .unwrap_or(default_family);
                let marker_style = (
                    attrs.list_marker_bold.unwrap_or(false),
                    attrs.list_marker_italic.unwrap_or(false),
                );
                let styles = if attrs.list_marker.is_none() {
                    &[(false, false), (true, false), (false, true), (true, true)][..]
                } else {
                    std::slice::from_ref(&marker_style)
                };
                let mut characters = FontCharacters::default();
                for ch in attrs.list_marker.as_deref().unwrap_or("").chars() {
                    characters.insert(ch);
                }
                for family in paragraph
                    .runs
                    .iter()
                    .filter_map(|run| {
                        let formatting = match run {
                            Run::Text(text) => &text.fmt,
                            Run::Tab(tab) => &tab.fmt,
                            Run::Field(field) => &field.fmt,
                            _ => return None,
                        };
                        formatting.font_family.as_deref()
                    })
                    .chain(std::iter::once(default_family))
                {
                    let family = attrs.list_marker_font_family.as_deref().unwrap_or(family);
                    for &(bold, italic) in styles {
                        self.name(family, bold, italic, &scripts, true);
                        self.characters(family, bold, italic, characters.clone());
                    }
                }
            });
        }
        stable_markers
    }

    /// The requirements measurement can reach, keyed as
    /// [`collect_font_requirements`] keys them, and the family a compound or
    /// quoted name paints under, which only the rasterizer looks up.
    pub fn finish(mut self) -> BTreeMap<String, FontRequirement> {
        let preferred = self.preferred_cjk;
        let runs = std::mem::take(&mut self.runs);
        let mut requirements = BTreeMap::new();
        self.merge_into(&mut requirements);
        add_painted_aliases(&mut requirements);
        prefer_cjk_script(&mut requirements, preferred);
        count_runs(&mut requirements, &runs);
        requirements
    }

    fn merge_into(self, requirements: &mut BTreeMap<String, FontRequirement>) {
        let Self {
            mut named,
            implicit,
            used,
            preferred_cjk: _,
            chart_families: _,
            runs: _,
        } = self;
        for (key, requirement) in implicit {
            if let Some(named) = named.get_mut(&key) {
                named.characters.extend(&requirement.characters);
            } else {
                requirements
                    .entry(key)
                    .and_modify(|kept| kept.characters.extend(&requirement.characters))
                    .or_insert(requirement);
            }
        }
        for (key, requirement) in named {
            match requirements.entry(key) {
                Entry::Occupied(mut kept) => {
                    kept.get_mut().characters.extend(&requirement.characters);
                    let scripts = &mut kept.get_mut().scripts;
                    for script in requirement.scripts {
                        if !scripts.contains(&script) {
                            scripts.push(script);
                        }
                    }
                }
                Entry::Vacant(slot) if used.contains(slot.key()) => {
                    slot.insert(requirement);
                }
                Entry::Vacant(_) => {}
            }
        }
    }

    /// A family and style the text names, which measurement reaches when `reached`.
    fn name(&mut self, family: &str, bold: bool, italic: bool, scripts: &[String], reached: bool) {
        let key = add_font_requirement(family, bold, italic, scripts, &mut self.named);
        if reached {
            self.used.insert(key);
        }
    }

    /// A family and style measurement resolves a slot the text leaves unnamed to.
    fn count_run(&mut self, family: &str, bold: bool, italic: bool) {
        let key = format!(
            "{}|{}|{}",
            family.to_lowercase(),
            u8::from(bold),
            u8::from(italic)
        );
        *self.runs.entry(key).or_insert(0) += 1;
    }

    fn reach(&mut self, family: &str, bold: bool, italic: bool, scripts: &[String]) {
        let key = add_font_requirement(family, bold, italic, scripts, &mut self.implicit);
        self.used.insert(key);
    }

    fn characters(&mut self, family: &str, bold: bool, italic: bool, characters: FontCharacters) {
        let key = add_font_requirement(family, bold, italic, &[], &mut self.implicit);
        self.implicit
            .get_mut(&key)
            .unwrap()
            .characters
            .extend(&characters);
    }
}

/// The family measurement gives text naming none: `defaults.fontFamily`, else Times New Roman.
pub fn default_font_family(defaults: &Value) -> &str {
    defaults
        .get("fontFamily")
        .and_then(Value::as_str)
        .unwrap_or("Times New Roman")
}

/// What chart text paints with, read off a chart's JSON whatever part of the
/// chart carries it.
#[derive(Default)]
struct ChartFontText<'a> {
    fonts: BTreeSet<&'a str>,
    italic: bool,
    strings: Vec<&'a str>,
}

impl<'a> ChartFontText<'a> {
    /// Styles under `points` are kept in the part but never painted: labels
    /// style per series, so they add text and no fonts.
    fn gather(&mut self, value: &'a Value, painted: bool) {
        match value {
            Value::String(string) => self.strings.push(string),
            Value::Array(items) => items.iter().for_each(|item| self.gather(item, painted)),
            Value::Object(fields) => {
                for (key, field) in fields {
                    match (key.as_str(), field) {
                        ("font", Value::String(font)) if painted => {
                            let font = css_primary_family(font);
                            if !font.is_empty() {
                                self.fonts.insert(font);
                            }
                        }
                        ("italic", Value::Bool(true)) if painted => self.italic = true,
                        ("points", _) => self.gather(field, false),
                        _ => self.gather(field, painted),
                    }
                }
            }
            _ => {}
        }
    }
}

/// The charts of `blocks`, whether blocks of their own or inline in a paragraph.
fn walk_charts(blocks: &[LayoutBlock], visit: &mut impl FnMut(&Value)) {
    fn chart_blocks(blocks: &[LayoutBlock], visit: &mut impl FnMut(&Value)) {
        for block in blocks {
            match block {
                LayoutBlock::Chart(chart) => visit(&chart.chart),
                LayoutBlock::Table(table) => {
                    for row in &table.rows {
                        for cell in &row.cells {
                            chart_blocks(&cell.blocks, visit);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    chart_blocks(blocks, visit);
    walk_paragraphs(blocks, &mut |paragraph| {
        for run in &paragraph.runs {
            if let Run::Image(image) = run
                && let Some(chart) = &image.inline_chart
            {
                visit(&chart.chart);
            }
        }
    });
}

fn walk_paragraphs(blocks: &[LayoutBlock], visit: &mut impl FnMut(&ParagraphBlock)) {
    for block in blocks {
        match block {
            LayoutBlock::Paragraph(paragraph) => walk_paragraph_contents(paragraph, visit),
            LayoutBlock::Table(table) => {
                for row in &table.rows {
                    for cell in &row.cells {
                        walk_paragraphs(&cell.blocks, visit);
                    }
                }
            }
            LayoutBlock::TextBox(text_box) => {
                for paragraph in &text_box.content {
                    walk_paragraph_contents(paragraph, visit);
                }
            }
            LayoutBlock::Shape(shape) => walk_shape_paragraphs(shape, visit),
            _ => {}
        }
    }
}

fn walk_paragraph_contents(paragraph: &ParagraphBlock, visit: &mut impl FnMut(&ParagraphBlock)) {
    visit(paragraph);
    for run in &paragraph.runs {
        if let Run::Image(image) = run
            && let Some(shape) = &image.inline_shape
        {
            walk_shape_paragraphs(shape, visit);
        }
    }
}

fn walk_shape_paragraphs(shape: &ShapeBlock, visit: &mut impl FnMut(&ParagraphBlock)) {
    if let Some(paragraphs) = &shape.inner_text {
        for paragraph in paragraphs {
            walk_paragraph_contents(paragraph, visit);
        }
    }
    for child in &shape.children {
        walk_shape_paragraphs(child, visit);
    }
}

fn count_runs(requirements: &mut BTreeMap<String, FontRequirement>, runs: &HashMap<String, u32>) {
    for (key, requirement) in requirements {
        requirement.runs = runs.get(key).copied().unwrap_or(0);
    }
}

fn add_font_requirement(
    family: &str,
    bold: bool,
    italic: bool,
    scripts: &[String],
    requirements: &mut BTreeMap<String, FontRequirement>,
) -> String {
    let key = format!(
        "{}|{}|{}",
        family.to_lowercase(),
        u8::from(bold),
        u8::from(italic)
    );
    let requirement = requirements
        .entry(key.clone())
        .or_insert_with(|| FontRequirement {
            key: key.clone(),
            family: family.to_owned(),
            bold,
            italic,
            scripts: Vec::new(),
            characters: FontCharacters::default(),
            runs: 0,
        });
    for script in scripts {
        if !requirement.scripts.contains(script) {
            requirement.scripts.push(script.clone());
        }
    }
    key
}

/// Names every family and style `paragraph` names and reaches those measurement
/// takes an unnamed slot from.
fn collect_paragraph_font_requirements(
    paragraph: &ParagraphBlock,
    scripts: &[String],
    fallback_family: &str,
    collector: &mut FontRequirementCollector,
) {
    use exav_office_base::ooxml_text::math::MathItem;

    let default_family = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.default_font_family.as_deref())
        .unwrap_or(fallback_family);
    collector.name(default_family, false, false, scripts, true);
    for run in &paragraph.runs {
        let (formatting, text) = match run {
            Run::Text(text) => (&text.fmt, Some(text)),
            Run::Tab(tab) => (&tab.fmt, None),
            Run::Field(field) => (&field.fmt, None),
            Run::Image(image) => {
                let Some(math) = &image.inline_math else {
                    continue;
                };
                for item in &math.items {
                    if let MathItem::Glyph {
                        text, bold, italic, ..
                    } = item
                    {
                        let scripts =
                            exav_office_base::ooxml_text::paragraph_scripts_with_han_fallback([text.as_str()], false);
                        collector.name("Cambria Math", *bold, *italic, &scripts, true);
                    }
                }
                continue;
            }
            _ => continue,
        };
        let include_regular = text.is_some();
        let bold = formatting.bold.unwrap_or(false);
        let italic = formatting.italic.unwrap_or(false);
        let slots = formatting.font_slots.as_ref();
        let complex_script = formatting.complex_script.unwrap_or(false);
        let content = match run {
            Run::Text(text) => text.text.as_str(),
            Run::Field(field) => field
                .fallback
                .as_deref()
                .filter(|text| !text.is_empty())
                .unwrap_or("1"),
            _ => "",
        };
        let hint = slots.and_then(|slots| slots.hint.as_deref()) == Some("eastAsia");
        let mut characters: [FontCharacters; 4] =
            std::array::from_fn(|_| FontCharacters::default());
        let mut slot_use = FontSlotUse::default();
        let mut slot_seen = [false; 4];
        for (ch, slot) in
            exav_office_base::ooxml_text::font_slot_characters(content, complex_script && text.is_some(), hint)
        {
            slot_seen[slot] = true;
            if text.is_some() {
                slot_use.east_asia |= slot == 2;
                slot_use.complex_script |= slot == 3;
            }
            if formatting.all_caps != Some(true) || text.is_none() {
                characters[slot].insert(ch);
            }
            if text.is_some()
                && (formatting.all_caps == Some(true) || formatting.small_caps == Some(true))
            {
                let language = formatting
                    .language
                    .as_ref()
                    .and_then(|language| match slot {
                        2 => language.east_asia.as_deref().or(language.latin.as_deref()),
                        3 => language.bidi.as_deref().or(language.latin.as_deref()),
                        _ => language.latin.as_deref(),
                    });
                for upper in exav_office_base::ooxml_text::uppercase_for_language(ch, language) {
                    characters[slot].insert(upper);
                }
            }
        }
        // Text typed into a complex-script run measures with its cs slot too.
        slot_use.complex_script |= complex_script;
        let cs_bold = formatting.bold_cs.unwrap_or(bold);
        let cs_italic = formatting.italic_cs.unwrap_or(italic);
        let mut name = |family: &str, bold: bool, italic: bool, reached: bool| {
            collector.name(family, bold, italic, scripts, reached);
            if include_regular {
                collector.name(family, false, false, scripts, reached);
            }
        };
        name(
            formatting.font_family.as_deref().unwrap_or(default_family),
            bold,
            italic,
            true,
        );
        if let Some(slots) = slots {
            for (family, bold, italic, reached) in [
                (slots.ascii.as_deref(), bold, italic, true),
                (slots.h_ansi.as_deref(), bold, italic, true),
                (slots.east_asia.as_deref(), bold, italic, slot_use.east_asia),
                (
                    slots.cs.as_deref(),
                    cs_bold,
                    cs_italic,
                    slot_use.complex_script,
                ),
            ] {
                if let Some(family) = family {
                    name(family, bold, italic, reached);
                }
            }
        }
        // What measurement takes a slot the run leaves unnamed from
        // (`family_for_slot` in ooxml-text).
        let run_family = formatting.font_family.as_deref().unwrap_or(fallback_family);
        let text_unnamed = slots
            .and_then(|slots| slots.h_ansi.as_deref().or(slots.ascii.as_deref()))
            .unwrap_or(run_family);
        let unnamed = if text.is_some() {
            text_unnamed
        } else {
            run_family
        };
        collector.reach(unnamed, bold, italic, scripts);
        // An empty text run takes its metrics from the run's family alone.
        collector.reach(run_family, bold, italic, scripts);
        if slot_use.east_asia {
            collector.reach(
                slots
                    .and_then(|slots| slots.east_asia.as_deref())
                    .unwrap_or(unnamed),
                bold,
                italic,
                scripts,
            );
        }
        // Text typed into a tab's or field's complex-script run resolves as text does.
        if slot_use.complex_script {
            collector.reach(
                slots
                    .and_then(|slots| slots.cs.as_deref())
                    .unwrap_or(text_unnamed),
                cs_bold,
                cs_italic,
                scripts,
            );
        }
        for (slot, characters) in characters.into_iter().enumerate() {
            if characters.is_empty() {
                continue;
            }
            let selected = slots.and_then(|slots| match slot {
                0 => slots.ascii.as_deref(),
                1 => slots.h_ansi.as_deref(),
                2 => slots.east_asia.as_deref(),
                _ => slots.cs.as_deref(),
            });
            let family = if text.is_some() {
                selected.unwrap_or(text_unnamed)
            } else {
                run_family
            };
            let (bold, italic) = if text.is_some() && slot == 3 {
                (cs_bold, cs_italic)
            } else {
                (bold, italic)
            };
            collector.characters(family, bold, italic, characters);
        }
        if text.is_some() {
            let mut drawn: Vec<(String, bool, bool)> = Vec::new();
            for slot in (0..4).filter(|slot| slot_seen[*slot]) {
                let selected = slots.and_then(|slots| match slot {
                    0 => slots.ascii.as_deref(),
                    1 => slots.h_ansi.as_deref(),
                    2 => slots.east_asia.as_deref(),
                    _ => slots.cs.as_deref(),
                });
                let family = selected.unwrap_or(text_unnamed);
                let (bold, italic) = if slot == 3 {
                    (cs_bold, cs_italic)
                } else {
                    (bold, italic)
                };
                let key = (family.to_lowercase(), bold, italic);
                if !drawn.contains(&key) {
                    collector.count_run(family, bold, italic);
                    drawn.push(key);
                }
            }
        }
    }
    if let Some(attrs) = &paragraph.attrs
        && attrs
            .list_marker
            .as_deref()
            .is_some_and(|marker| !marker.is_empty())
        && attrs.list_marker_hidden != Some(true)
    {
        let first_run_family = paragraph.runs.iter().find_map(|run| match run {
            Run::Text(text) => text.fmt.font_family.as_deref(),
            _ => None,
        });
        collector.name(
            attrs
                .list_marker_font_family
                .as_deref()
                .or(first_run_family)
                .unwrap_or(default_family),
            attrs.list_marker_bold.unwrap_or(false),
            attrs.list_marker_italic.unwrap_or(false),
            scripts,
            false,
        );
        let first_text_run = paragraph.runs.iter().find_map(|run| match run {
            Run::Text(text) => Some(text),
            _ => None,
        });
        collector.reach(
            attrs
                .list_marker_font_family
                .as_deref()
                .or_else(|| first_text_run.and_then(|text| text.fmt.font_family.as_deref()))
                .unwrap_or(default_family),
            attrs.list_marker_bold.unwrap_or(false),
            attrs.list_marker_italic.unwrap_or(false),
            scripts,
        );
        let family = attrs
            .list_marker_font_family
            .as_deref()
            .or_else(|| first_text_run.and_then(|text| text.fmt.font_family.as_deref()))
            .unwrap_or(default_family);
        let mut characters = FontCharacters::default();
        for ch in attrs.list_marker.as_deref().unwrap_or("").chars() {
            characters.insert(ch);
        }
        let bold = attrs.list_marker_bold.unwrap_or(false);
        let italic = attrs.list_marker_italic.unwrap_or(false);
        if attrs.list_marker_font_family.is_none()
            && let Some(painted) = attrs.default_font_family.as_deref()
            && painted != family
        {
            collector.name(painted, bold, italic, scripts, false);
            collector.reach(painted, bold, italic, scripts);
            collector.characters(painted, bold, italic, characters.clone());
        }
        collector.characters(family, bold, italic, characters);
    }
}

/// Adds the family each compound or quoted name paints under, which only the
/// rasterizer looks up.
fn add_painted_aliases(requirements: &mut BTreeMap<String, FontRequirement>) {
    let painted: Vec<FontRequirement> = requirements
        .values()
        .filter(|requirement| {
            let family = css_primary_family(&requirement.family);
            family != requirement.family && !family.is_empty()
        })
        .cloned()
        .collect();
    for requirement in painted {
        let key = add_font_requirement(
            css_primary_family(&requirement.family),
            requirement.bold,
            requirement.italic,
            &requirement.scripts,
            requirements,
        );
        requirements
            .get_mut(&key)
            .unwrap()
            .characters
            .extend(&requirement.characters);
    }
}

fn prefer_cjk_script(
    requirements: &mut BTreeMap<String, FontRequirement>,
    preferred: Option<&str>,
) {
    if let Some(preferred) = preferred {
        for requirement in requirements.values_mut() {
            prefer_script(&mut requirement.scripts, preferred);
        }
    }
}

/// Moves `preferred` ahead of the other CJK scripts in `scripts`, keeping every
/// other script where it was.
fn prefer_script(scripts: &mut Vec<String>, preferred: &str) {
    let Some(at) = scripts.iter().position(|script| script == preferred) else {
        return;
    };
    let Some(first_cjk) = scripts.iter().position(|script| script.starts_with("cjk-")) else {
        return;
    };
    if first_cjk < at {
        let script = scripts.remove(at);
        scripts.insert(first_cjk, script);
    }
}

fn paragraph_scripts(paragraph: &ParagraphBlock) -> Vec<String> {
    paragraph_scripts_with_han_fallback(paragraph, false)
}

fn paragraph_scripts_with_han_fallback(
    paragraph: &ParagraphBlock,
    include_han_fallback: bool,
) -> Vec<String> {
    exav_office_base::ooxml_text::paragraph_scripts_with_languages(
        paragraph.runs.iter().filter_map(|run| match run {
            Run::Text(text) => Some((
                text.text.as_str(),
                text.fmt
                    .language
                    .as_ref()
                    .and_then(|language| language.east_asia.as_deref()),
            )),
            _ => None,
        }),
        include_han_fallback,
    )
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TableMeasurementFrame {
    pub horizontal_frame: Option<crate::docx_layout::types::HorizontalFrame>,
    /// Width of the page `horizontal_frame` was placed on; page-relative
    /// floats resolve against it, not against the first section's page.
    pub page_width: Option<f64>,
    pub section_width_known: bool,
    pub allow_side_switch: bool,
}

impl From<bool> for TableMeasurementFrame {
    fn from(frame: bool) -> Self {
        Self {
            horizontal_frame: None,
            page_width: None,
            section_width_known: frame,
            allow_side_switch: frame,
        }
    }
}

pub fn measure_blocks_without_table_compat_shift(
    blocks: &mut [LayoutBlock],
    content_width: f64,
    config: &MeasurementConfig,
) -> Result<Vec<BlockExtent>, String> {
    let measurement = TableCellMeasurement {
        config,
        suppress_contextual_spacing: false,
        depth: 0,
    };
    blocks
        .iter_mut()
        .map(|block| measurement.measure_block(block, content_width, false, Default::default()))
        .collect()
}

/// Measures flow in pagination's column slots.
pub fn measure_blocks_with_column_frames(
    blocks: &mut [LayoutBlock],
    widths: &[f64],
    table_frames: &[impl Copy + Into<TableMeasurementFrame>],
    config: &MeasurementConfig,
    page_geometry: Option<&FloatPageGeometry>,
    shape_offsets: &BTreeMap<usize, f64>,
    column_bands: &BTreeMap<usize, Vec<ColumnWidthBand>>,
) -> Result<Vec<BlockExtent>, String> {
    let default_width = widths.first().copied().unwrap_or(0.0);
    let (extracted, _) = extract_floating_zones_recorded(
        blocks,
        default_width,
        widths,
        FloatWidthPolicy::for_document(blocks.iter()),
        table_frames,
        config,
        page_geometry,
        shape_offsets,
        false,
    )?;
    let (paragraph_zones, zones_by_anchor) = group_floating_zones(extracted);
    let marks = section_break_marks(blocks);
    if column_bands.is_empty() {
        return measure_float_flow(
            blocks,
            widths,
            default_width,
            config,
            &paragraph_zones,
            &zones_by_anchor,
            &marks,
        );
    }
    let mut flow = FlowState::default();
    blocks
        .iter_mut()
        .enumerate()
        .map(|(index, block)| {
            crate::docx_layout::progress::tick();
            flow.measure(
                index,
                block,
                widths,
                default_width,
                config,
                &paragraph_zones,
                &zones_by_anchor,
                &marks,
                column_bands.get(&index).map(Vec::as_slice),
            )
        })
        .collect()
}

/// Whether float measurement clears its floating zones at `block`: page,
/// column and section breaks and a paragraph that breaks the page before it.
pub fn resets_float_flow(block: &LayoutBlock) -> bool {
    matches!(
        block,
        LayoutBlock::PageBreak(_) | LayoutBlock::ColumnBreak(_) | LayoutBlock::SectionBreak(_)
    ) || crate::docx_layout::keep_together::paragraph_breaks_before(block)
}

#[doc(hidden)]
pub fn floating_zone_kinds_with_column_frames(
    blocks: &[LayoutBlock],
    content_width: f64,
    widths: &[f64],
    width_policy: FloatWidthPolicy,
    frames: &[TableMeasurementFrame],
    config: &MeasurementConfig,
    page_geometry: Option<&FloatPageGeometry>,
) -> Result<(bool, bool), String> {
    let (zones, _) = extract_floating_zones_recorded(
        blocks,
        content_width,
        widths,
        width_policy,
        frames,
        config,
        page_geometry,
        &BTreeMap::new(),
        false,
    )?;
    Ok((
        !zones.is_empty(),
        zones.iter().any(|zone| zone.margin_relative),
    ))
}

type ParagraphZones = BTreeMap<usize, Vec<FloatingZone>>;
type AnchorZones = HashMap<usize, Vec<FloatingZone>>;

fn group_floating_zones(extracted: Vec<AnchoredFloatingZone>) -> (ParagraphZones, AnchorZones) {
    let mut margin_groups = BTreeMap::<u64, Vec<AnchoredFloatingZone>>::new();
    let mut paragraph_zones = ParagraphZones::new();
    for anchored in extracted {
        if anchored.margin_relative {
            margin_groups
                .entry(anchored.zone.top_y.to_bits())
                .or_default()
                .push(anchored);
        } else {
            paragraph_zones
                .entry(anchored.anchor_block_index)
                .or_default()
                .push(anchored.zone);
        }
    }
    let mut zones_by_anchor = AnchorZones::new();
    for group in margin_groups.into_values() {
        let earliest = group
            .iter()
            .map(|anchored| anchored.anchor_block_index)
            .min()
            .unwrap_or(0);
        for anchored in group {
            let anchor = if anchored.zone.full_width_block {
                0
            } else {
                earliest
            };
            zones_by_anchor
                .entry(anchor)
                .or_default()
                .push(anchored.zone);
        }
    }
    (paragraph_zones, zones_by_anchor)
}

/// Bare paragraph marks that carry a section break and print no line.
pub fn section_break_marks(blocks: &[LayoutBlock]) -> Vec<bool> {
    blocks
        .iter()
        .enumerate()
        .map(|(index, block)| {
            is_section_break_mark(
                block,
                index
                    .checked_sub(1)
                    .and_then(|previous| blocks.get(previous)),
                blocks.get(index + 1),
            )
        })
        .collect()
}

pub fn is_section_break_mark(
    block: &LayoutBlock,
    previous: Option<&LayoutBlock>,
    next: Option<&LayoutBlock>,
) -> bool {
    matches!(block, LayoutBlock::Paragraph(paragraph) if paragraph.runs.is_empty())
        && matches!(next, Some(LayoutBlock::SectionBreak(_)))
        && previous.is_some_and(|block| !matches!(block, LayoutBlock::SectionBreak(_)))
}

pub(crate) fn is_collapsible_section_mark(
    block: &LayoutBlock,
    previous: Option<&LayoutBlock>,
    next: Option<&LayoutBlock>,
    incoming_type: Option<SectionBreakType>,
    incoming_columns: Option<&ColumnLayout>,
) -> bool {
    if !is_section_break_mark(block, previous, next)
        || crate::docx_layout::break_policy::breaks_before_block(block).is_some()
        || incoming_columns.is_some_and(|columns| columns.count > 1.0)
        || !matches!(
            incoming_type.unwrap_or(SectionBreakType::NextPage),
            SectionBreakType::NextPage | SectionBreakType::OddPage | SectionBreakType::EvenPage
        )
    {
        return false;
    }
    let LayoutBlock::Paragraph(paragraph) = block else {
        return false;
    };
    let Some(LayoutBlock::SectionBreak(ending)) = next else {
        return false;
    };
    if paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.has_source_content)
        == Some(true)
        || ending
            .columns
            .as_ref()
            .is_some_and(|columns| columns.count > 1.0)
    {
        return false;
    }
    if let Some(LayoutBlock::PageBreak(page_break)) = previous {
        return page_break.section_mark_ineligible != Some(true);
    }
    !matches!(previous, Some(LayoutBlock::ColumnBreak(_)))
        && ending.break_type.unwrap_or(SectionBreakType::NextPage) == SectionBreakType::NextPage
        && match incoming_type.unwrap_or(SectionBreakType::NextPage) {
            SectionBreakType::NextPage => true,
            SectionBreakType::OddPage => paragraph
                .attrs
                .as_ref()
                .is_none_or(|attrs| attrs.borders.is_none()),
            _ => false,
        }
}

pub(crate) fn measured_section_break_mark(
    measured: &[MeasuredBlock],
    index: usize,
    incoming_type: Option<SectionBreakType>,
    incoming_columns: Option<&ColumnLayout>,
) -> bool {
    matches!(&measured[index].measure, BlockExtent::Paragraph(measure) if measure.lines.is_empty())
        && is_collapsible_section_mark(
            &measured[index].block,
            index
                .checked_sub(1)
                .and_then(|previous| measured.get(previous))
                .map(|mb| &mb.block),
            measured.get(index + 1).map(|mb| &mb.block),
            incoming_type,
            incoming_columns,
        )
}

pub(crate) fn measured_section_break_marks(
    measured: &[MeasuredBlock],
    final_type: Option<SectionBreakType>,
    final_columns: Option<&ColumnLayout>,
) -> Vec<bool> {
    let mut next_section: Option<&crate::docx_layout::types::SectionBreakBlock> = None;
    let mut incoming_type = final_type;
    let mut incoming_columns = final_columns;
    let mut marks = vec![false; measured.len()];
    for index in (0..measured.len()).rev() {
        if let LayoutBlock::SectionBreak(section) = &measured[index].block {
            incoming_type = next_section.map_or(final_type, |section| section.break_type);
            incoming_columns =
                next_section.map_or(final_columns, |section| section.columns.as_ref());
            next_section = Some(section);
        }
        marks[index] =
            measured_section_break_mark(measured, index, incoming_type, incoming_columns);
    }
    marks
}

fn measure_float_flow(
    blocks: &mut [LayoutBlock],
    widths: &[f64],
    default_width: f64,
    config: &MeasurementConfig,
    paragraph_zones: &ParagraphZones,
    zones_by_anchor: &AnchorZones,
    section_break_marks: &[bool],
) -> Result<Vec<BlockExtent>, String> {
    let mut flow = FlowState::default();
    let mut measured = Vec::with_capacity(blocks.len());
    for (index, block) in blocks.iter_mut().enumerate() {
        measured.push(flow.measure(
            index,
            block,
            widths,
            default_width,
            config,
            paragraph_zones,
            zones_by_anchor,
            section_break_marks,
            None,
        )?);
    }
    Ok(measured)
}

/// Where the float flow stands between two blocks.
#[derive(Clone, Debug, Default)]
struct FlowState {
    cumulative_y: f64,
    active_zones: Vec<FloatingZone>,
}

impl FlowState {
    #[allow(clippy::too_many_arguments)]
    fn measure(
        &mut self,
        index: usize,
        block: &mut LayoutBlock,
        widths: &[f64],
        default_width: f64,
        config: &MeasurementConfig,
        paragraph_zones: &ParagraphZones,
        zones_by_anchor: &AnchorZones,
        section_break_marks: &[bool],
        column_bands: Option<&[ColumnWidthBand]>,
    ) -> Result<BlockExtent, String> {
        self.enter(
            resets_float_flow(block),
            paragraph_zones.get(&index).map(Vec::as_slice),
            zones_by_anchor.get(&index).map(Vec::as_slice),
        );
        self.measure_entered(
            block,
            widths.get(index).copied().unwrap_or(default_width),
            config,
            section_break_marks.get(index).copied().unwrap_or(false),
            column_bands,
        )
    }

    fn enter(
        &mut self,
        resets: bool,
        paragraph_zones: Option<&[FloatingZone]>,
        margin_zones: Option<&[FloatingZone]>,
    ) {
        let Self {
            cumulative_y,
            active_zones,
        } = self;
        if resets {
            active_zones.clear();
            *cumulative_y = 0.0;
        }
        if let Some(zones) = paragraph_zones {
            // A paragraph-anchored band hangs off its own anchor, which sits at
            // `cumulative_y` in the frame the earlier bands were measured in.
            if active_zones.len() + zones.len() <= MAX_ACTIVE_ZONES {
                active_zones.extend(zones.iter().map(|zone| FloatingZone {
                    top_y: zone.top_y + *cumulative_y,
                    bottom_y: zone.bottom_y + *cumulative_y,
                    ..zone.clone()
                }));
            } else {
                *cumulative_y = 0.0;
                active_zones.clear();
                active_zones.extend_from_slice(zones);
            }
        }
        if let Some(zones) = margin_zones {
            // Anchors the flow has not advanced past share one origin.
            if *cumulative_y == 0.0 && active_zones.len() + zones.len() <= MAX_ACTIVE_ZONES {
                active_zones.extend(zones.iter().cloned());
            } else {
                *cumulative_y = 0.0;
                active_zones.clear();
                active_zones.extend_from_slice(zones);
            }
        }
    }

    fn measure_entered(
        &mut self,
        block: &mut LayoutBlock,
        width: f64,
        config: &MeasurementConfig,
        section_break_mark: bool,
        column_bands: Option<&[ColumnWidthBand]>,
    ) -> Result<BlockExtent, String> {
        let Self {
            cumulative_y,
            active_zones,
        } = self;
        let mut width = width;
        let column_bands = match column_bands {
            Some(bands)
                if active_zones.len() + bands.iter().filter(|band| band.width < width).count()
                    > MAX_ACTIVE_ZONES =>
            {
                width = bands.iter().map(|band| band.width).fold(width, f64::min);
                None
            }
            bands => bands,
        };
        // A bare paragraph mark carrying section properties is the section
        // break itself and prints no line, unless it is everything its section
        // holds: Word lays such a section out one line tall.
        let mut local_zones = Vec::new();
        let zones = if let Some(bands) = column_bands {
            local_zones.clone_from(active_zones);
            local_zones.extend(bands.iter().filter(|band| band.width < width).map(|band| {
                FloatingZone {
                    left_margin: 0.0,
                    right_margin: width - band.width,
                    top_y: band.top + *cumulative_y,
                    bottom_y: (band.bottom + *cumulative_y).min(MAX_COLUMN_ZONE_Y),
                    segments: Vec::new(),
                    full_width_block: false,
                }
            }));
            local_zones.as_slice()
        } else {
            active_zones.as_slice()
        };
        let mut extent = if section_break_mark {
            BlockExtent::Paragraph(ParagraphExtent {
                lines: Vec::new(),
                total_height: 0.0,
            })
        } else {
            measure_block_with_context(
                block,
                width,
                config,
                ParagraphMeasureContext {
                    floating_zones: (!zones.is_empty()).then_some(zones),
                    cumulative_y: *cumulative_y,
                    in_table_cell: false,
                },
            )?
        };
        if let (Some(bands), BlockExtent::Paragraph(paragraph)) = (column_bands, &mut extent) {
            // Fragment widths already include the column inset used while shaping.
            let mut y = match block {
                LayoutBlock::Paragraph(block) => {
                    crate::docx_layout::paragraph_spacing::get_spacing_before(block)
                }
                _ => 0.0,
            };
            for line in &mut paragraph.lines {
                y += line.float_skip_before.unwrap_or(0.0);
                if let Some(band) = bands.iter().find(|band| band.top <= y && y < band.bottom) {
                    let column_inset = width - band.width;
                    line.right_offset = line
                        .right_offset
                        .map(|offset| (offset - column_inset).max(0.0));
                }
                y += line.line_height;
            }
        }
        if !matches!(block, LayoutBlock::Table(table) if table.floating.is_some())
            && !matches!(block, LayoutBlock::Shape(shape) if anchored_shape(shape))
        {
            *cumulative_y += extent_height(&extent);
        }
        Ok(extent)
    }

    fn same_as(&self, other: &Self) -> bool {
        self.cumulative_y.to_bits() == other.cumulative_y.to_bits()
            && self.active_zones.len() == other.active_zones.len()
            && self
                .active_zones
                .iter()
                .zip(&other.active_zones)
                .all(|(left, right)| left.same_as(right))
    }
}

impl FloatingZone {
    fn same_as(&self, other: &Self) -> bool {
        self.left_margin.to_bits() == other.left_margin.to_bits()
            && self.right_margin.to_bits() == other.right_margin.to_bits()
            && self.top_y.to_bits() == other.top_y.to_bits()
            && self.bottom_y.to_bits() == other.bottom_y.to_bits()
            && self.full_width_block == other.full_width_block
            && self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(left, right)| {
                    left.left_offset.to_bits() == right.left_offset.to_bits()
                        && left.available_width.to_bits() == right.available_width.to_bits()
                })
    }
}

/// A block's replay record for [`FloatFlowReplay`].
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct FloatFlowStep {
    starts: bool,
    zones: Vec<FloatingZone>,
    cumulative_y: f64,
}

impl FloatFlowStep {
    /// Whether this block starts a float flow segment.
    pub fn starts(&self) -> bool {
        self.starts
    }
}

/// The state of an earlier float flow, rebuilt one [`FloatFlowStep`] at a time.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct FloatFlowReplay {
    state: FlowState,
    started: bool,
}

impl FloatFlowReplay {
    /// Moves past the block `step` was taken at.
    pub fn advance(&mut self, step: &FloatFlowStep) {
        self.state.enter(
            step.starts,
            (!step.zones.is_empty()).then_some(step.zones.as_slice()),
            None,
        );
        self.state.cumulative_y = step.cumulative_y;
        self.started = true;
    }
}

/// Incremental measurement of a float flow segment.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct FloatSegmentFlow {
    state: FlowState,
    started: bool,
}

impl FloatSegmentFlow {
    /// A flow at the segment's first block.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resumes measurement from the replayed float state.
    pub fn resume(replay: &FloatFlowReplay) -> Self {
        Self {
            state: replay.state.clone(),
            started: replay.started,
        }
    }

    /// Measures the next block, returning `Ok(None)` for margin-relative zones.
    #[allow(clippy::too_many_arguments)]
    pub fn measure(
        &mut self,
        block: &mut LayoutBlock,
        width: f64,
        default_width: f64,
        width_policy: FloatWidthPolicy,
        table_frame: impl Copy + Into<TableMeasurementFrame>,
        config: &MeasurementConfig,
        page_geometry: Option<&FloatPageGeometry>,
        section_break_mark: bool,
    ) -> Result<Option<(BlockExtent, FontChainDependencies, FloatFlowStep)>, String> {
        let (extracted, zone_dependencies) = extract_floating_zones_recorded(
            std::slice::from_ref(block),
            default_width,
            &[width],
            width_policy,
            &[table_frame],
            config,
            page_geometry,
            &BTreeMap::new(),
            true,
        )?;
        if extracted.iter().any(|zone| zone.margin_relative) {
            return Ok(None);
        }
        let zones = extracted
            .into_iter()
            .map(|anchored| anchored.zone)
            .collect::<Vec<_>>();
        let resets = resets_float_flow(block);
        let starts = resets || !self.started;
        self.started = true;
        let state = &mut self.state;
        let (extent, mut reads) = FontChainDependencies::capture(|| {
            state.enter(
                resets,
                (!zones.is_empty()).then_some(zones.as_slice()),
                None,
            );
            state.measure_entered(block, width, config, section_break_mark, None)
        });
        let zone_reads = zone_dependencies
            .into_iter()
            .next()
            .unwrap_or_else(FontChainDependencies::unknown);
        reads.extend(&zone_reads);
        zone_reads.record();
        let step = FloatFlowStep {
            starts,
            zones,
            cumulative_y: self.state.cumulative_y,
        };
        Ok(Some((extent?, reads, step)))
    }

    /// Whether the current and replayed float states match bit for bit.
    pub fn matches(&self, replay: &FloatFlowReplay) -> bool {
        self.state.same_as(&replay.state)
    }
}

/// [`measure_blocks_with_floats`] a few blocks at a time. The floating zones
/// are found once up front; [`Self::measure_until`] then measures the blocks in
/// order and can stop after any of them, and the extents equal one call's.
pub struct FloatFlow {
    default_width: f64,
    paragraph_zones: ParagraphZones,
    zones_by_anchor: AnchorZones,
    marks: Vec<bool>,
    state: FlowState,
    measured: Vec<BlockExtent>,
    font_dependencies: Vec<FontChainDependencies>,
    zone_dependencies: Vec<FontChainDependencies>,
    steps: Option<Vec<FloatFlowStep>>,
}

impl FloatFlow {
    pub fn with_width_policy(
        blocks: &[LayoutBlock],
        widths: &[f64],
        width_policy: FloatWidthPolicy,
        table_frames: &[impl Copy + Into<TableMeasurementFrame>],
        config: &MeasurementConfig,
        page_geometry: Option<&FloatPageGeometry>,
    ) -> Result<Self, String> {
        let default_width = widths.first().copied().unwrap_or(0.0);
        let (extracted, zone_dependencies) = extract_floating_zones_recorded(
            blocks,
            default_width,
            widths,
            width_policy,
            table_frames,
            config,
            page_geometry,
            &BTreeMap::new(),
            true,
        )?;
        let (paragraph_zones, zones_by_anchor) = group_floating_zones(extracted);
        Ok(Self {
            default_width,
            paragraph_zones,
            zones_by_anchor,
            marks: section_break_marks(blocks),
            state: FlowState::default(),
            measured: Vec::with_capacity(blocks.len()),
            font_dependencies: Vec::with_capacity(blocks.len()),
            zone_dependencies,
            steps: None,
        })
    }

    /// Enables replay recording before measurement, except for margin-relative zones.
    #[doc(hidden)]
    pub fn record_steps(mut self) -> Self {
        assert!(self.measured.is_empty(), "enable replay before measuring");
        if self.zones_by_anchor.is_empty() {
            self.steps = Some(Vec::with_capacity(self.measured.capacity()));
        }
        self
    }

    /// Blocks measured so far.
    pub fn measured(&self) -> usize {
        self.measured.len()
    }

    /// The extents of the blocks measured so far.
    pub fn extents(&self) -> &[BlockExtent] {
        &self.measured
    }

    pub fn font_dependencies(&self) -> &[FontChainDependencies] {
        &self.font_dependencies
    }

    /// Takes the replay records and stops recording.
    #[doc(hidden)]
    pub fn take_steps(&mut self) -> Option<Vec<FloatFlowStep>> {
        self.steps.take()
    }

    /// Measures the next blocks up to `end`, exclusive. `blocks` and `widths`
    /// are the ones the flow was created for.
    pub fn measure_until(
        &mut self,
        blocks: &mut [LayoutBlock],
        widths: &[f64],
        config: &MeasurementConfig,
        end: usize,
    ) -> Result<(), String> {
        for index in self.measured.len()..end.min(blocks.len()) {
            let starts = self.steps.is_some() && (index == 0 || resets_float_flow(&blocks[index]));
            let (extent, mut dependencies) = FontChainDependencies::capture(|| {
                self.state.measure(
                    index,
                    &mut blocks[index],
                    widths,
                    self.default_width,
                    config,
                    &self.paragraph_zones,
                    &self.zones_by_anchor,
                    &self.marks,
                    None,
                )
            });
            dependencies.extend(&self.zone_dependencies[index]);
            dependencies.record();
            self.measured.push(extent?);
            self.font_dependencies.push(dependencies);
            if let Some(steps) = self.steps.as_mut() {
                steps.push(FloatFlowStep {
                    starts,
                    zones: self
                        .paragraph_zones
                        .get(&index)
                        .cloned()
                        .unwrap_or_default(),
                    cumulative_y: self.state.cumulative_y,
                });
            }
        }
        Ok(())
    }

    pub fn into_extents(self) -> Vec<BlockExtent> {
        self.measured
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ParagraphMeasureContext<'a> {
    pub(crate) floating_zones: Option<&'a [FloatingZone]>,
    pub(crate) cumulative_y: f64,
    pub(crate) in_table_cell: bool,
}

impl ParagraphMeasureContext<'_> {
    const TABLE_CELL: Self = Self {
        floating_zones: None,
        cumulative_y: 0.0,
        in_table_cell: true,
    };
}

pub fn measure_block(
    block: &mut LayoutBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Result<BlockExtent, String> {
    measure_block_with_context(block, content_width, config, Default::default())
}

fn measure_block_with_context(
    block: &mut LayoutBlock,
    content_width: f64,
    config: &MeasurementConfig,
    context: ParagraphMeasureContext<'_>,
) -> Result<BlockExtent, String> {
    match block {
        LayoutBlock::Paragraph(paragraph) => {
            measure_inline_shape_text(paragraph, config, context.in_table_cell)?;
            measure_paragraph_with_context(paragraph, content_width, config, context)
                .map(BlockExtent::Paragraph)
        }
        LayoutBlock::Table(table) => {
            measure_table(table, content_width, config).map(BlockExtent::Table)
        }
        LayoutBlock::Image(image) => Ok(BlockExtent::Image(ImageExtent {
            width: rotation_bound(&image.rotation_bounds, "width").unwrap_or(image.width),
            height: rotation_bound(&image.rotation_bounds, "height").unwrap_or(image.height),
        })),
        LayoutBlock::Shape(shape) => {
            measure_shape(shape, config, context.in_table_cell).map(BlockExtent::Shape)
        }
        LayoutBlock::Chart(chart) => Ok(BlockExtent::Chart(ChartExtent {
            width: chart.width,
            height: chart.height,
        })),
        LayoutBlock::TextBox(text_box) => {
            let margins = text_box.margins.as_ref();
            let left = margins.map_or(7.0, |value| value.left);
            let right = margins.map_or(7.0, |value| value.right);
            let top = margins.map_or(4.0, |value| value.top);
            let bottom = margins.map_or(4.0, |value| value.bottom);
            let inner_width = (text_box.width - left - right).max(1.0);
            let inner_context = ParagraphMeasureContext {
                in_table_cell: context.in_table_cell,
                ..Default::default()
            };
            let inner_measures = text_box
                .content
                .iter()
                .map(|paragraph| {
                    measure_paragraph_with_context(paragraph, inner_width, config, inner_context)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let content_height = inner_measures
                .iter()
                .map(|measure| measure.total_height)
                .sum::<f64>();
            Ok(BlockExtent::TextBox(TextBoxExtent {
                width: text_box.width,
                height: text_box.height.unwrap_or(content_height + top + bottom),
                inner_measures,
            }))
        }
        LayoutBlock::Reserved(reserved) => Ok(BlockExtent::Image(ImageExtent {
            width: reserved
                .width
                .unwrap_or(content_width)
                .min(content_width.max(0.0))
                .max(0.0),
            height: reserved.height,
        })),
        LayoutBlock::SectionBreak(_) => Ok(BlockExtent::SectionBreak),
        LayoutBlock::PageBreak(_) => Ok(BlockExtent::PageBreak),
        LayoutBlock::ColumnBreak(_) => Ok(BlockExtent::ColumnBreak),
        LayoutBlock::Unsupported => Ok(BlockExtent::Unsupported),
    }
}

fn rotation_bound(bounds: &Option<Value>, field: &str) -> Option<f64> {
    bounds.as_ref()?.get(field)?.as_f64()
}

pub(crate) fn measure_paragraph(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Result<ParagraphExtent, String> {
    measure_paragraph_with_context(paragraph, content_width, config, Default::default())
}

fn measure_paragraph_with_context(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
    context: ParagraphMeasureContext<'_>,
) -> Result<ParagraphExtent, String> {
    let lookup = extent_cache_lookup(paragraph, content_width, config, context);
    if let ExtentLookup::Hit(extent) = lookup {
        return Ok(extent);
    }
    #[cfg(any())]
    EXTENT_MEASURE_CALLS.with(|calls| calls.set(calls.get() + 1));
    let (extent, dependencies) = FontChainDependencies::capture(|| {
        let measured = crate::docx_layout::leading_inline_box::measurement_paragraph(paragraph);
        let paragraph = measured.as_ref();
        let measure = |paragraph: &ParagraphBlock| {
            if !content_width.is_finite() || content_width <= 0.0 {
                synthetic_paragraph_extent(paragraph, content_width)
            } else {
                crate::docx_layout::typed_measure::measure_paragraph(paragraph, content_width, config, context)
                    .unwrap_or_else(|| {
                        if config.font_chains.values().all(Vec::is_empty)
                            || config
                                .font_chains
                                .contains_key("@betteroffice/fonts/coverage")
                        {
                            wrapped_synthetic_paragraph_extent(paragraph, content_width)
                        } else {
                            synthetic_paragraph_extent(paragraph, content_width)
                        }
                    })
            }
        };
        let mut extent = measure(paragraph);
        if extent.lines.len() == 1
            && let Some(attrs) = &paragraph.attrs
            && let Some(size) = attrs.default_font_size.filter(|size| *size > 0.0)
            && attrs.horizontal_rules.is_empty()
            && attrs.list_marker.as_deref().is_none_or(str::is_empty)
            && paragraph.runs.iter().any(|run| matches!(run, Run::Text(_)))
            && paragraph.runs.iter().all(|run| match run {
                Run::Text(text) => {
                    text.fmt.font_size.is_some_and(|run_size| run_size > size)
                        && (attrs.doc_grid_pitch_px.is_none()
                            || text.fmt.snap_to_grid != Some(false))
                        && text.text.chars().all(|ch| matches!(ch, ' ' | '\u{3000}'))
                }
                Run::Image(image) => floats_off_the_line(image),
                _ => false,
            })
        {
            // A blank run in the mark's own format keeps the empty-line floor.
            let mark_runs = if attrs.suppress_empty_paragraph_height == Some(true) {
                Vec::new()
            } else {
                vec![Run::Text(crate::docx_layout::types::TextRun {
                    fmt: crate::docx_layout::types::RunFormatting::default(),
                    text: " ".to_owned(),
                    pm_start: None,
                    pm_end: None,
                    inline_sdt_widget: None,
                })]
            };
            let mark_extent = measure(&ParagraphBlock {
                runs: mark_runs,
                ..paragraph.clone()
            });
            let line = &mut extent.lines[0];
            if let [mark_line] = mark_extent.lines.as_slice()
                && mark_line.line_height < line.line_height
                && mark_extent.total_height < extent.total_height
                && mark_line.float_skip_before == line.float_skip_before
            {
                line.line_height = mark_line.line_height;
                line.ascent = mark_line.ascent;
                line.descent = mark_line.descent;
                extent.total_height = mark_extent.total_height;
            }
        }
        extent
    });
    let mut extent = extent;
    crate::docx_layout::leading_inline_box::restore_extent(paragraph, &mut extent);
    measure_horizontal_rules(paragraph, &mut extent);
    measure_rule_pictures(paragraph, &mut extent);
    if let ExtentLookup::Miss(Some(key)) = lookup {
        let weight = extent_weight(&extent) + dependencies.retained_bytes();
        EXTENT_CACHE.with(|cache| {
            cache
                .borrow_mut()
                .insert_hot(key, extent.clone(), dependencies, weight)
        });
    }
    Ok(extent)
}

const MAX_EXTENT_CACHE_ENTRIES: usize = 4_096;
const MAX_EXTENT_CACHE_KEY_BYTES: usize = 8 * 1024 * 1024;
/// Estimated retained bytes of cached extents per generation.
const MAX_EXTENT_CACHE_VALUE_BYTES: usize = 32 * 1024 * 1024;

fn extent_weight(extent: &ParagraphExtent) -> usize {
    use std::mem::size_of;
    size_of::<ParagraphExtent>()
        + extent.lines.capacity() * size_of::<TypesetRow>()
        + extent
            .lines
            .iter()
            .map(|row| {
                row.segments
                    .as_ref()
                    .map_or(0, |v| v.capacity() * size_of::<TypesetRowSegment>())
                    + row
                        .run_advances
                        .as_ref()
                        .map_or(0, |v| v.capacity() * size_of::<TypesetRunAdvance>())
                    + row
                        .cluster_advances
                        .as_ref()
                        .map_or(0, |v| v.capacity() * size_of::<TypesetClusterAdvance>())
                    + row
                        .bidi_slices
                        .as_ref()
                        .map_or(0, |v| v.capacity() * size_of::<TypesetBidiSlice>())
                    + row.glyph_runs.as_ref().map_or(0, String::capacity)
                    + row
                        .inline_list_marker
                        .as_ref()
                        .and_then(|marker| marker.shape.as_deref())
                        .map_or(0, |shape| {
                            std::mem::size_of_val(shape)
                                + shape.family.capacity()
                                + shape.runs.capacity()
                                    * size_of::<exav_office_base::ooxml_text::measure::InlineListMarkerRun>()
                                + shape
                                    .runs
                                    .iter()
                                    .map(|run| {
                                        run.text.capacity()
                                            + run.glyphs.capacity()
                                                * size_of::<exav_office_base::ooxml_text::ShapedGlyph>()
                                    })
                                    .sum::<usize>()
                        })
            })
            .sum::<usize>()
}
/// Serialized paragraph inputs past this size are measured uncached.
const MAX_EXTENT_KEY_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct ExtentCacheGeneration {
    entries: HashMap<
        Vec<u8>,
        (ParagraphExtent, FontChainDependencies, usize),
        foldhash::fast::RandomState,
    >,
    key_bytes: usize,
    value_bytes: usize,
}

impl ExtentCacheGeneration {
    fn would_overflow(&self, key: &[u8], weight: usize) -> bool {
        self.entries.len() >= MAX_EXTENT_CACHE_ENTRIES
            || self.key_bytes.saturating_add(key.len()) > MAX_EXTENT_CACHE_KEY_BYTES
            || self.value_bytes.saturating_add(weight) > MAX_EXTENT_CACHE_VALUE_BYTES
    }

    fn insert(
        &mut self,
        key: Vec<u8>,
        extent: ParagraphExtent,
        dependencies: FontChainDependencies,
        weight: usize,
    ) {
        self.remove(&key);
        self.key_bytes += key.len();
        self.value_bytes += weight;
        self.entries.insert(key, (extent, dependencies, weight));
    }

    fn remove(&mut self, key: &[u8]) -> Option<(ParagraphExtent, FontChainDependencies, usize)> {
        let (extent, dependencies, weight) = self.entries.remove(key)?;
        self.key_bytes = self.key_bytes.saturating_sub(key.len());
        self.value_bytes = self.value_bytes.saturating_sub(weight);
        Some((extent, dependencies, weight))
    }
}

/// Measured paragraph extents reused across pagination passes; same
/// two-generation aging as `ooxml_text`'s shape cache.
#[derive(Default)]
struct ExtentCache {
    hot: ExtentCacheGeneration,
    cold: ExtentCacheGeneration,
}

impl ExtentCache {
    fn get(&mut self, key: &[u8], chains: FontChains<'_>) -> Option<ParagraphExtent> {
        if let Some((extent, dependencies, _)) = self.hot.entries.get(key) {
            if dependencies.matches(chains) {
                dependencies.record();
                return Some(extent.clone());
            }
            self.hot.remove(key);
        }
        let (extent, dependencies, weight) = self.cold.remove(key)?;
        if !dependencies.matches(chains) {
            return None;
        }
        dependencies.record();
        self.insert_hot(key.to_vec(), extent.clone(), dependencies, weight);
        Some(extent)
    }

    fn insert_hot(
        &mut self,
        key: Vec<u8>,
        extent: ParagraphExtent,
        dependencies: FontChainDependencies,
        weight: usize,
    ) {
        if self.hot.would_overflow(&key, weight) {
            self.cold = std::mem::take(&mut self.hot);
        }
        self.hot.insert(key, extent, dependencies, weight);
    }
}

thread_local! {
    static EXTENT_CACHE: RefCell<ExtentCache> = RefCell::new(ExtentCache::default());
    /// Key scratch reused per lookup so a hit allocates nothing.
    static EXTENT_KEY_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn clear_extent_cache() {
    let _ = EXTENT_CACHE.try_with(|cache| *cache.borrow_mut() = ExtentCache::default());
    let _ = EXTENT_KEY_BUF.try_with(|scratch| *scratch.borrow_mut() = Vec::new());
    let _ = INLINE_SHAPE_DEPENDENCIES
        .try_with(|cache| *cache.borrow_mut() = InlineShapeDependencies::default());
}

enum ExtentLookup {
    Hit(ParagraphExtent),
    /// The built key to insert under, or `None` for uncached inputs.
    Miss(Option<Vec<u8>>),
}

/// Key over every input a measure reads; oversized inputs run uncached.
fn extent_cache_lookup(
    paragraph: &ParagraphBlock,
    content_width: f64,
    config: &MeasurementConfig,
    context: ParagraphMeasureContext<'_>,
) -> ExtentLookup {
    EXTENT_KEY_BUF.with(|scratch| {
        let key = &mut *scratch.borrow_mut();
        key.clear();
        if crate::docx_layout::extent_key::encode(key, paragraph).is_err() {
            return ExtentLookup::Miss(None);
        }
        if key.len() > MAX_EXTENT_KEY_BYTES {
            return ExtentLookup::Miss(None);
        }
        key.extend_from_slice(&content_width.to_bits().to_le_bytes());
        key.extend_from_slice(&context.cumulative_y.to_bits().to_le_bytes());
        key.push(u8::from(context.in_table_cell));
        match context.floating_zones {
            None => key.push(0),
            Some(zones) => {
                key.push(1);
                key.extend_from_slice(&(zones.len() as u64).to_le_bytes());
                for zone in zones {
                    for value in [
                        zone.left_margin,
                        zone.right_margin,
                        zone.top_y,
                        zone.bottom_y,
                    ] {
                        key.extend_from_slice(&value.to_bits().to_le_bytes());
                    }
                    key.push(zone.full_width_block as u8);
                    key.extend_from_slice(&(zone.segments.len() as u64).to_le_bytes());
                    for strip in &zone.segments {
                        key.extend_from_slice(&strip.left_offset.to_bits().to_le_bytes());
                        key.extend_from_slice(&strip.available_width.to_bits().to_le_bytes());
                    }
                }
            }
        }
        key.extend_from_slice(&config_fingerprint(config).to_le_bytes());
        let (store, availability) = crate::docx_layout::measure_font_cache_identity(&config.font_chains);
        key.extend_from_slice(&store.to_le_bytes());
        key.extend_from_slice(&availability.to_le_bytes());
        match EXTENT_CACHE.with(|cache| {
            cache
                .borrow_mut()
                .get(key, FontChains::BTree(&config.font_chains))
        }) {
            Some(extent) => ExtentLookup::Hit(extent),
            None => ExtentLookup::Miss(Some(key.clone())),
        }
    })
}

fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x00000100000001b3);
    }
    hash
}

fn config_fingerprint(config: &MeasurementConfig) -> u64 {
    let mut hash = fnv1a(0xcbf29ce484222325, &[config.authoritative_shaping as u8]);
    hash = fnv1a(hash, config.defaults.to_string().as_bytes());
    fnv1a(hash, config.compat.to_string().as_bytes())
}

/// Word lays a single-spaced line holding nothing but inline VML `o:hr`
/// pictures at the tallest picture's height; the paragraph mark's font adds
/// no room.
fn measure_rule_pictures(paragraph: &ParagraphBlock, extent: &mut ParagraphExtent) {
    if paragraph
        .attrs
        .as_ref()
        .is_some_and(|attrs| attrs.leading_inline_box.is_some())
    {
        return;
    }
    let rule_picture = |run: &crate::docx_layout::types::Run| match run {
        crate::docx_layout::types::Run::Image(image) if image.horizontal_rule == Some(true) => {
            (image.position.is_none()
                && !crate::docx_layout::cell_layout::is_floating_image(
                    image.wrap_type.as_deref(),
                    image.display_mode.as_deref(),
                )
                && image.display_mode.as_deref() != Some("block")
                && image.wrap_type.as_deref() != Some("topAndBottom")
                && image.rotation_deg.is_none_or(|deg| deg == 0.0))
            .then_some(image.height)
        }
        _ => None,
    };
    let single_spaced = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.spacing.as_ref())
        .is_none_or(|spacing| {
            spacing
                .line_rule
                .as_deref()
                .is_none_or(|rule| rule == "auto")
                && spacing.line.is_none_or(|line| (line - 1.0).abs() < 1e-6)
        });
    if !single_spaced || !paragraph.runs.iter().any(|run| rule_picture(run).is_some()) {
        return;
    }
    for line in &mut extent.lines {
        let mut rule_height = None;
        let mut standalone = true;
        for (index, run) in paragraph
            .runs
            .iter()
            .enumerate()
            .take(line.tail_run + 1)
            .skip(line.head_run)
        {
            if index == line.tail_run && line.tail_char == 0 {
                continue;
            }
            match run {
                crate::docx_layout::types::Run::Text(text)
                    if text.text.is_empty() || text.fmt.hidden == Some(true) => {}
                _ => match rule_picture(run) {
                    Some(height) => {
                        rule_height = Some(rule_height.unwrap_or(0.0_f64).max(height));
                    }
                    None => standalone = false,
                },
            }
        }
        let Some(height) = rule_height.filter(|height| *height > 0.0 && standalone) else {
            continue;
        };
        extent.total_height += height - line.line_height;
        line.line_height = height;
        line.ascent = height;
        line.descent = 0.0;
    }
}

fn measure_horizontal_rules(paragraph: &ParagraphBlock, extent: &mut ParagraphExtent) {
    let Some(attrs) = paragraph
        .attrs
        .as_ref()
        .filter(|attrs| !attrs.horizontal_rules.is_empty())
    else {
        return;
    };
    if attrs
        .spacing
        .as_ref()
        .and_then(|spacing| spacing.line_rule.as_deref())
        == Some("exact")
    {
        return;
    }
    for line in &mut extent.lines {
        let mut height = 0.0_f64;
        let mut standalone = true;
        let mut rule_count = 0;
        for (index, run) in paragraph
            .runs
            .iter()
            .enumerate()
            .take(line.tail_run + 1)
            .skip(line.head_run)
        {
            if index == line.tail_run && line.tail_char == 0 {
                continue;
            }
            if matches!(run, crate::docx_layout::types::Run::Text(text) if text.fmt.hidden == Some(true)) {
                continue;
            }
            if let Some(rule) = attrs
                .horizontal_rules
                .iter()
                .find(|rule| run.pm_start() == Some(rule.pm_start))
            {
                height = height.max(rule.height + 1.0);
                rule_count += 1;
            } else if !matches!(run, crate::docx_layout::types::Run::Text(text) if text.text.is_empty()) {
                standalone = false;
            }
        }
        if height <= 0.0 {
            continue;
        }
        let original_height = line.line_height;
        if standalone && rule_count == 1 {
            line.line_height = line.line_height.max(height);
            line.ascent = line.line_height;
            line.descent = 0.0;
        } else if height > line.ascent {
            let extra = height - line.ascent;
            line.ascent += extra;
            line.line_height += extra;
        }
        extent.total_height += line.line_height - original_height;
    }
}

const SYNTHETIC_ADVANCE_EM: f64 = 1.0;

fn valid_font_size(size: Option<f64>, fallback: f64) -> f64 {
    size.filter(|size| size.is_finite() && *size > 0.0)
        .unwrap_or(fallback)
}

fn synthetic_font_px(run: &crate::docx_layout::types::RunFormatting, default_font_size: f64) -> f64 {
    let size = valid_font_size(run.font_size, default_font_size);
    let script_scale = if run.superscript == Some(true) || run.subscript == Some(true) {
        0.75
    } else {
        1.0
    };
    size * 96.0 / 72.0 * script_scale
}

fn synthetic_scalar_count(text: &str, all_caps: Option<bool>) -> usize {
    if all_caps == Some(true) {
        text.chars().flat_map(char::to_uppercase).count()
    } else {
        text.chars().count()
    }
}

fn synthetic_text_width(
    text: &str,
    run: &crate::docx_layout::types::RunFormatting,
    default_font_size: f64,
) -> f64 {
    let scalars = synthetic_scalar_count(text, run.all_caps) as f64;
    let letter_spacing = run
        .letter_spacing
        .filter(|spacing| spacing.is_finite() && *spacing > 0.0 && *spacing <= 1_000.0)
        .unwrap_or(0.0);
    let horizontal_scale = run
        .horizontal_scale
        .filter(|scale| scale.is_finite() && *scale > 0.0 && *scale <= 600.0)
        .map(|scale| scale / 100.0)
        .unwrap_or(1.0);
    scalars
        * (synthetic_font_px(run, default_font_size) * SYNTHETIC_ADVANCE_EM + letter_spacing)
        * horizontal_scale
}

fn synthetic_inline_marker(
    paragraph: &ParagraphBlock,
    default_font_size: f64,
    content_width: f64,
) -> Option<exav_office_base::ooxml_text::measure::InlineListMarker<f64>> {
    let attrs = paragraph.attrs.as_ref()?;
    let marker = attrs
        .list_marker
        .as_deref()
        .filter(|marker| !marker.is_empty())?;
    let hanging = attrs.indent.as_ref().and_then(|indent| indent.hanging);
    if attrs.list_marker_hidden == Some(true) || hanging.unwrap_or(0.0) != 0.0 {
        return None;
    }
    let first_text = paragraph.runs.iter().find_map(|run| match run {
        Run::Text(text) => Some(&text.fmt),
        _ => None,
    });
    let size_pt = valid_font_size(
        attrs
            .list_marker_font_size
            .or_else(|| first_text.and_then(|fmt| fmt.font_size)),
        default_font_size,
    );
    let size_px = (size_pt * 96.0 / 72.0) as f32;
    let space = size_px * SYNTHETIC_ADVANCE_EM as f32;
    let attrs = crate::docx_layout::typed_measure::attrs_in(attrs)?;
    let marker = exav_office_base::ooxml_text::measure::inline_list_marker(
        &attrs,
        marker.chars().count() as f32 * space,
        space,
        size_px,
        content_width as f32,
    )
    .ok()?;
    Some(exav_office_base::ooxml_text::measure::InlineListMarker {
        width: f64::from(marker.width),
        advance: f64::from(marker.advance),
        shape: None,
    })
}

pub(crate) fn synthetic_inline_image_width(image: &crate::docx_layout::types::ImageRun) -> f64 {
    let floating = matches!(
        image.wrap_type.as_deref(),
        Some("square" | "tight" | "through" | "behind" | "inFront")
    ) || image.display_mode.as_deref() == Some("float");
    if floating {
        return 0.0;
    }
    rotation_bound(&image.rotation_bounds, "width")
        .unwrap_or(image.width)
        .max(0.0)
}

/// `w:spacing` mapped onto a line rule, in the same precedence order the
/// measured path uses. `None` is single spacing, which leaves the box alone.
fn synthetic_line_rule(spacing: Option<&ParagraphSpacing>) -> Option<LineSpacingRule> {
    let spacing = spacing?;
    match (
        spacing.line_rule.as_deref(),
        spacing.line,
        spacing.line_unit.as_deref(),
    ) {
        (Some("exact"), Some(line), _) => Some(LineSpacingRule::Exact {
            px: line.max(0.0) as f32,
        }),
        (Some("atLeast"), Some(line), _) => Some(LineSpacingRule::AtLeast {
            px: line.max(0.0) as f32,
        }),
        (_, Some(line), Some("multiplier")) => Some(LineSpacingRule::Auto {
            line_240ths: (line * 240.0).round().clamp(0.0, 24_000_000.0) as u32,
        }),
        (_, Some(line), Some("px")) => Some(LineSpacingRule::Exact {
            px: line.max(0.0) as f32,
        }),
        _ => None,
    }
}

fn synthetic_row(
    head_run: usize,
    head_char: usize,
    tail_run: usize,
    tail_char: usize,
    width: f64,
    font_px: f64,
    rule: Option<&LineSpacingRule>,
) -> TypesetRow {
    let (ascent, descent, line_height) = match rule {
        // single spacing is the identity, so skip the f32 box round-trip
        None | Some(LineSpacingRule::Auto { line_240ths: 240 }) => {
            (font_px * 0.8, font_px * 0.2, font_px * 1.15)
        }
        Some(rule) => {
            let ruled = apply_spacing_rule(
                LineBox {
                    ascent: (font_px * 0.8) as f32,
                    descent: (font_px * 0.2) as f32,
                    leading: (font_px * 0.15) as f32,
                },
                rule,
            );
            (
                f64::from(ruled.ascent),
                f64::from(ruled.descent),
                f64::from(ruled.height()),
            )
        }
    };
    TypesetRow {
        head_run,
        head_char,
        tail_run,
        tail_char,
        width,
        ascent,
        descent,
        line_height,
        synthetic_fallback: Some(true),
        marker_tab_offset: None,
        ..TypesetRow::default()
    }
}

struct SyntheticRows<'a> {
    lines: Vec<TypesetRow>,
    head_run: usize,
    head_char: usize,
    tail_run: usize,
    tail_char: usize,
    width: f64,
    font_px: f64,
    default_font_px: f64,
    content_width: Option<f64>,
    first_line_indent: f64,
    body_line_indent: f64,
    rule: Option<&'a LineSpacingRule>,
}

impl SyntheticRows<'_> {
    fn finish(&mut self, tail_run: usize, tail_char: usize) {
        self.lines.push(synthetic_row(
            self.head_run,
            self.head_char,
            tail_run,
            tail_char,
            if self.content_width.is_some() {
                self.width
            } else {
                0.0
            },
            self.font_px,
            self.rule,
        ));
        self.head_run = tail_run;
        self.head_char = tail_char;
        self.width = 0.0;
        self.font_px = self.default_font_px;
    }

    fn push(&mut self, run: usize, start: usize, end: usize, width: f64, font_px: f64) {
        if self.width > 0.0
            && self.content_width.is_some_and(|limit| {
                let indent = if self.lines.is_empty() {
                    self.first_line_indent
                } else {
                    self.body_line_indent
                };
                self.width + width > (limit - indent).max(0.0)
            })
        {
            self.finish(self.tail_run, self.tail_char);
            self.head_run = run;
            self.head_char = start;
        }
        self.tail_run = run;
        self.tail_char = end;
        self.width += width;
        self.font_px = self.font_px.max(font_px);
    }
}

fn synthetic_paragraph_extent(paragraph: &ParagraphBlock, content_width: f64) -> ParagraphExtent {
    let default_font_size = valid_font_size(
        paragraph
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.default_font_size),
        11.0,
    );
    let default_font_px = default_font_size * 96.0 / 72.0;
    let spacing = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.spacing.as_ref());
    let rule = synthetic_line_rule(spacing);
    let measurable = content_width.is_finite() && content_width > 0.0;
    let slot = |width: f64| if measurable { width } else { 0.0 };

    let mut lines = Vec::new();
    let mut head_run = 0usize;
    let mut font_px = default_font_px;
    let mut line_width = 0.0f64;
    for (index, run) in paragraph.runs.iter().enumerate() {
        match run {
            Run::Text(text) => {
                font_px = font_px.max(synthetic_font_px(&text.fmt, default_font_size));
                if text.text != "\u{200b}" {
                    line_width += synthetic_text_width(&text.text, &text.fmt, default_font_size);
                }
            }
            Run::Tab(tab) => {
                font_px = font_px.max(synthetic_font_px(&tab.fmt, default_font_size));
                line_width += tab.width.unwrap_or(48.0).max(0.0);
            }
            Run::Image(image) => line_width += synthetic_inline_image_width(image),
            Run::Reserved(reserved) => line_width += reserved.width,
            Run::Field(field) => {
                font_px = font_px.max(synthetic_font_px(&field.fmt, default_font_size));
                let fallback = field
                    .fallback
                    .as_deref()
                    .filter(|text| !text.is_empty())
                    .unwrap_or("1");
                line_width += synthetic_text_width(fallback, &field.fmt, default_font_size);
            }
            Run::LineBreak(_) => {
                lines.push(synthetic_row(
                    head_run,
                    0,
                    index,
                    0,
                    slot(line_width),
                    font_px,
                    rule.as_ref(),
                ));
                head_run = index + 1;
                font_px = default_font_px;
                line_width = 0.0;
            }
            Run::Unsupported => {}
        }
    }
    let tail_run = paragraph.runs.len().saturating_sub(1).max(head_run);
    let tail_char = paragraph.runs.get(tail_run).map_or(0, |run| match run {
        Run::Text(text) => text.text.encode_utf16().count(),
        _ => 0,
    });
    lines.push(synthetic_row(
        head_run,
        0,
        tail_run,
        tail_char,
        slot(line_width),
        font_px,
        rule.as_ref(),
    ));
    lines[0].inline_list_marker =
        synthetic_inline_marker(paragraph, default_font_size, content_width);

    ParagraphExtent {
        total_height: spacing.and_then(|value| value.before).unwrap_or(0.0)
            + lines.iter().map(|line| line.line_height).sum::<f64>()
            + spacing.and_then(|value| value.after).unwrap_or(0.0),
        lines,
    }
}

fn wrapped_synthetic_paragraph_extent(
    paragraph: &ParagraphBlock,
    content_width: f64,
) -> ParagraphExtent {
    let default_font_size = valid_font_size(
        paragraph
            .attrs
            .as_ref()
            .and_then(|attrs| attrs.default_font_size),
        11.0,
    );
    let default_font_px = default_font_size * 96.0 / 72.0;
    let spacing = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.spacing.as_ref());
    let rule = synthetic_line_rule(spacing);
    let measurable = content_width.is_finite() && content_width > 0.0;

    let indent = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.indent.as_ref());
    let has_list_marker = paragraph.attrs.as_ref().is_some_and(|attrs| {
        attrs.list_marker_hidden != Some(true)
            && attrs
                .list_marker
                .as_ref()
                .is_some_and(|marker| !marker.is_empty())
    });
    let left = indent.and_then(|indent| indent.left).unwrap_or(0.0);
    let hanging = indent.and_then(|indent| indent.hanging).unwrap_or(0.0);
    let first_line = indent.and_then(|indent| indent.first_line).unwrap_or(0.0);
    let inline_marker = synthetic_inline_marker(paragraph, default_font_size, content_width);
    let marker_inset = |is_first_line| {
        let (inset_left, inset_first) = if inline_marker.is_some() {
            (left, first_line)
        } else {
            (left.max(0.0), first_line.max(0.0))
        };
        let (padding, shift) = crate::docx_layout::display_list::line_text_insets(
            inset_left,
            hanging.max(0.0),
            inset_first,
            is_first_line,
            true,
            inline_marker.as_ref().map_or(0.0, |marker| marker.advance),
        );
        padding + shift - left
    };
    let line_width = content_width
        - indent.and_then(|indent| indent.left).unwrap_or(0.0)
        - indent.and_then(|indent| indent.right).unwrap_or(0.0);
    let mut rows = SyntheticRows {
        lines: Vec::new(),
        head_run: 0,
        head_char: 0,
        tail_run: 0,
        tail_char: 0,
        width: 0.0,
        font_px: default_font_px,
        default_font_px,
        content_width: measurable.then_some(line_width.max(0.0)),
        first_line_indent: if has_list_marker {
            marker_inset(true)
        } else {
            first_line - hanging
        },
        body_line_indent: if has_list_marker {
            marker_inset(false)
        } else {
            0.0
        },
        rule: rule.as_ref(),
    };
    for (index, run) in paragraph.runs.iter().enumerate() {
        match run {
            Run::Text(text) => {
                let font_px = synthetic_font_px(&text.fmt, default_font_size);
                if text.text.is_empty() || text.text == "\u{200b}" {
                    rows.font_px = rows.font_px.max(font_px);
                }
                if text.text != "\u{200b}" {
                    let mut offset = 0;
                    for cluster in text.text.graphemes(true) {
                        let width = synthetic_text_width(cluster, &text.fmt, default_font_size);
                        let end = offset + cluster.encode_utf16().count();
                        rows.push(index, offset, end, width, font_px);
                        offset = end;
                    }
                }
            }
            Run::Tab(tab) => rows.push(
                index,
                0,
                1,
                tab.width.unwrap_or(48.0).max(0.0),
                synthetic_font_px(&tab.fmt, default_font_size),
            ),
            Run::Image(image) => rows.push(
                index,
                0,
                1,
                synthetic_inline_image_width(image),
                default_font_px,
            ),
            Run::Reserved(reserved) => rows.push(index, 0, 1, reserved.width, default_font_px),
            Run::Field(field) => {
                let fallback = field
                    .fallback
                    .as_deref()
                    .filter(|text| !text.is_empty())
                    .unwrap_or("1");
                rows.push(
                    index,
                    0,
                    1,
                    synthetic_text_width(fallback, &field.fmt, default_font_size),
                    synthetic_font_px(&field.fmt, default_font_size),
                );
            }
            Run::LineBreak(_) => {
                rows.finish(index, 0);
                rows.head_run = index + 1;
                rows.head_char = 0;
            }
            Run::Unsupported => {}
        }
    }
    let tail_run = paragraph.runs.len().saturating_sub(1).max(rows.head_run);
    let tail_char = paragraph.runs.get(tail_run).map_or(0, |run| match run {
        Run::Text(text) => text.text.encode_utf16().count(),
        Run::LineBreak(_) => 0,
        _ => 1,
    });
    rows.finish(tail_run, tail_char);
    let mut lines = rows.lines;
    lines[0].inline_list_marker = inline_marker;

    ParagraphExtent {
        total_height: spacing.and_then(|value| value.before).unwrap_or(0.0)
            + lines.iter().map(|line| line.line_height).sum::<f64>()
            + spacing.and_then(|value| value.after).unwrap_or(0.0),
        lines,
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_floating_zones_recorded(
    blocks: &[LayoutBlock],
    content_width: f64,
    widths: &[f64],
    width_policy: FloatWidthPolicy,
    table_wrap_frames: &[impl Copy + Into<TableMeasurementFrame>],
    config: &MeasurementConfig,
    page_geometry: Option<&FloatPageGeometry>,
    shape_offsets: &BTreeMap<usize, f64>,
    record_dependencies: bool,
) -> Result<(Vec<AnchoredFloatingZone>, Vec<FontChainDependencies>), String> {
    let mut zones = Vec::new();
    let mut dependencies = if record_dependencies {
        Vec::with_capacity(blocks.len())
    } else {
        Vec::new()
    };
    for (block_index, block) in blocks.iter().enumerate() {
        let content_width = width_policy.resolve(content_width, widths.get(block_index).copied());
        let mut extract = || -> Result<(), String> {
            match block {
                LayoutBlock::Paragraph(paragraph) => {
                    let frame: TableMeasurementFrame = table_wrap_frames
                        .get(block_index)
                        .copied()
                        .map(Into::into)
                        .unwrap_or(false.into());
                    extract_image_zones(
                        paragraph,
                        block_index,
                        if frame.horizontal_frame.is_some() {
                            widths.get(block_index).copied().unwrap_or(content_width)
                        } else {
                            content_width
                        },
                        frame.horizontal_frame,
                        frame.page_width,
                        page_geometry,
                        &mut zones,
                    );
                }
                LayoutBlock::Table(table) => {
                    let frame: TableMeasurementFrame = table_wrap_frames
                        .get(block_index)
                        .copied()
                        .map(Into::into)
                        .unwrap_or(false.into());
                    extract_table_zone(
                        table,
                        block_index,
                        content_width,
                        widths
                            .get(block_index)
                            .copied()
                            .filter(|_| frame.section_width_known),
                        frame.allow_side_switch,
                        config,
                        &mut zones,
                    )?;
                }
                LayoutBlock::TextBox(text_box) => extract_text_box_zone(
                    text_box,
                    block_index,
                    content_width,
                    page_geometry,
                    &mut zones,
                ),
                LayoutBlock::Shape(shape) => extract_shape_zone(
                    shape,
                    block_index,
                    content_width,
                    page_geometry,
                    shape_offsets.get(&block_index).copied(),
                    &mut zones,
                ),
                _ => {}
            }
            Ok(())
        };
        if record_dependencies {
            let (result, reads) = FontChainDependencies::capture(extract);
            result?;
            dependencies.push(reads);
        } else {
            extract()?;
        }
    }
    Ok((zones, dependencies))
}

/// Whether a line runs past a float rather than stopping at its wider side.
fn flows_past(strip_left: f64, strip_right: f64, band: f64) -> bool {
    strip_left >= MIN_WRAP_SEGMENT_WIDTH
        && strip_right >= MIN_WRAP_SEGMENT_WIDTH
        && band < strip_left.min(strip_right)
}

fn extract_shape_zone(
    shape: &ShapeBlock,
    block_index: usize,
    content_width: f64,
    geometry: Option<&FloatPageGeometry>,
    resolved_x: Option<f64>,
    zones: &mut Vec<AnchoredFloatingZone>,
) {
    let Some(position) = shape.position.as_ref() else {
        return;
    };
    if !matches!(
        shape.wrap_type.as_deref(),
        Some("square" | "tight" | "through" | "topAndBottom")
    ) || shape.width <= 0.0
        || shape.height <= 0.0
    {
        return;
    }
    let margin_left = geometry.map_or(0.0, |g| g.margin_left);
    let page_width = geometry.map_or(content_width, |g| g.page_width);
    let horizontal = position.horizontal.as_ref();
    let page_relative = horizontal.and_then(|axis| axis.relative_to.as_deref()) == Some("page");
    let base_x = if page_relative { -margin_left } else { 0.0 };
    let frame_width = if page_relative {
        page_width
    } else {
        content_width
    };
    let x = resolved_x.unwrap_or_else(|| {
        base_x
            + match horizontal.and_then(|axis| axis.align.as_deref()) {
                Some("right" | "outside") => frame_width - shape.width,
                Some("center") => (frame_width - shape.width) / 2.0,
                Some("left" | "inside") => 0.0,
                _ => horizontal.and_then(|axis| axis.pos_offset).unwrap_or(0.0),
            }
    });
    let vertical = position.vertical.as_ref();
    let margin_top = geometry.map_or(0.0, |g| g.margin_top);
    let content_height = geometry.map_or(0.0, |g| g.content_height);
    let (base_y, frame_height) = match vertical.and_then(|axis| axis.relative_to.as_deref()) {
        Some("page") => (
            -margin_top,
            geometry.map_or(content_height, |g| g.page_height),
        ),
        Some("paragraph" | "line") => (0.0, 0.0),
        _ => (0.0, content_height),
    };
    let y = base_y
        + match vertical.and_then(|axis| axis.align.as_deref()) {
            Some("bottom") => frame_height - shape.height,
            Some("center") => (frame_height - shape.height) / 2.0,
            Some("top") => 0.0,
            _ => vertical.and_then(|axis| axis.pos_offset).unwrap_or(0.0),
        };
    let distances = shape.wrap_distances.as_ref();
    let left = x - distances.map_or(0.0, |d| d.left);
    let right = x + shape.width + distances.map_or(0.0, |d| d.right);
    let top_y = y - distances.map_or(0.0, |d| d.top);
    let bottom_y = y + shape.height + distances.map_or(0.0, |d| d.bottom);
    if right <= 0.0 || left >= content_width || bottom_y <= 0.0 {
        return;
    }
    let full_width_block = shape.wrap_type.as_deref() == Some("topAndBottom")
        || (left <= 0.0 && right >= content_width);
    let mut segments = Vec::new();
    let (left_margin, right_margin) = if full_width_block {
        (0.0, 0.0)
    } else {
        let strip_left = left.max(0.0);
        let strip_right = (content_width - right).max(0.0);
        let text_on_left = match shape.wrap_text.as_deref() {
            Some("left") => true,
            Some("right") => false,
            // `bothSides` is the schema default and the only value that puts
            // text past an interior float; `largest` keeps one side.
            None | Some("bothSides")
                if flows_past(strip_left, strip_right, (right - left).max(0.0)) =>
            {
                segments = vec![
                    FloatStrip {
                        left_offset: 0.0,
                        available_width: strip_left,
                    },
                    FloatStrip {
                        left_offset: right.max(0.0),
                        available_width: strip_right,
                    },
                ];
                false
            }
            _ => strip_left > strip_right,
        };
        if !segments.is_empty() {
            (0.0, 0.0)
        } else if text_on_left {
            (0.0, (content_width - left).max(0.0))
        } else {
            (right.max(0.0), 0.0)
        }
    };
    zones.push(AnchoredFloatingZone {
        zone: FloatingZone {
            left_margin,
            right_margin,
            top_y,
            bottom_y,
            segments,
            full_width_block,
        },
        anchor_block_index: block_index,
        margin_relative: is_margin_relative(Some(position)),
    });
}

fn extract_image_zones(
    paragraph: &ParagraphBlock,
    block_index: usize,
    content_width: f64,
    horizontal_frame: Option<crate::docx_layout::types::HorizontalFrame>,
    frame_page_width: Option<f64>,
    page_geometry: Option<&FloatPageGeometry>,
    zones: &mut Vec<AnchoredFloatingZone>,
) {
    for run in &paragraph.runs {
        let Run::Image(image) = run else {
            continue;
        };
        let wraps = matches!(
            image.wrap_type.as_deref(),
            Some("square" | "tight" | "through")
        ) || (image.display_mode.as_deref() == Some("float")
            && image.css_float.as_deref() != Some("none"));
        if !wraps || image.wrap_type.as_deref() == Some("topAndBottom") {
            continue;
        }
        let vertical = image
            .position
            .as_ref()
            .and_then(|value| value.vertical.as_ref());
        let top_y = if vertical.is_some_and(|value| {
            value.align.as_deref() == Some("top") && value.relative_to.as_deref() == Some("margin")
        }) {
            0.0
        } else {
            vertical
                .and_then(|value| value.pos_offset)
                .map_or(0.0, emu_to_pixels)
        };
        let (left_margin, right_margin) =
            if let (Some(frame), Some(page)) = (horizontal_frame, page_geometry) {
                let geom = crate::docx_layout::display_list::PageFloatGeom {
                    page_width: frame_page_width.unwrap_or(page.page_width),
                    page_height: page.page_height,
                    margin_left: frame.margin_left,
                    margin_top: page.margin_top,
                    content_width: frame.content_width,
                    content_height: page.content_height,
                    horizontal_frame: Some(frame),
                };
                let (x, _) = crate::docx_layout::display_list::resolve_anchored_position(
                    image.position.as_ref(),
                    image.css_float.as_deref(),
                    image.width,
                    image.height,
                    0.0,
                    &geom,
                );
                let x = frame.margin_left + x - frame.column_x;
                let (left, right) = if x + image.width / 2.0 < content_width / 2.0 {
                    (x + image.width + image.dist_right.unwrap_or(12.0), 0.0)
                } else {
                    (0.0, content_width - x + image.dist_left.unwrap_or(12.0))
                };
                clamp_margins(left, right, content_width)
            } else {
                anchored_margins(
                    image.position.as_ref(),
                    image.css_float.as_deref(),
                    image.width,
                    image.dist_left.unwrap_or(12.0),
                    image.dist_right.unwrap_or(12.0),
                    content_width,
                )
            };
        if left_margin <= 0.0 && right_margin <= 0.0 {
            continue;
        }
        zones.push(AnchoredFloatingZone {
            zone: FloatingZone {
                left_margin,
                right_margin,
                top_y: top_y - image.dist_top.unwrap_or(0.0),
                bottom_y: top_y + image.height + image.dist_bottom.unwrap_or(0.0),
                segments: Vec::new(),
                full_width_block: false,
            },
            anchor_block_index: block_index,
            margin_relative: is_margin_relative(image.position.as_ref()),
        });
    }
}

/// Per block, whether its float flow (up to the next [`resets_float_flow`]
/// block) holds a paragraph with a negative indent. Painting lets such a line
/// run past a wrap margin, so its tables keep main's wrap side: a frame flag
/// passed to [`measure_blocks_with_table_wrap_frames`] must be false there.
pub fn negative_indent_float_flows(blocks: &[&LayoutBlock]) -> Vec<bool> {
    let mut flows = vec![false; blocks.len()];
    let mut start = 0;
    for index in 1..=blocks.len() {
        if index == blocks.len() || resets_float_flow(blocks[index]) {
            let negative = blocks[start..index]
                .iter()
                .any(|block| has_negative_side_indent(block));
            flows[start..index].fill(negative);
            start = index;
        }
    }
    flows
}

fn has_negative_side_indent(block: &LayoutBlock) -> bool {
    let LayoutBlock::Paragraph(paragraph) = block else {
        return false;
    };
    let Some(indent) = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.indent.as_ref())
    else {
        return false;
    };
    let left = indent.left.unwrap_or(0.0);
    let first = left + indent.first_line.unwrap_or(0.0) - indent.hanging.unwrap_or(0.0);
    left < 0.0 || first < 0.0 || indent.right.unwrap_or(0.0) < 0.0
}

fn extract_table_zone(
    table: &TableBlock,
    block_index: usize,
    content_width: f64,
    column_width: Option<f64>,
    allow_side_switch: bool,
    config: &MeasurementConfig,
    zones: &mut Vec<AnchoredFloatingZone>,
) -> Result<(), String> {
    if table.floating.is_none() {
        return Ok(());
    }
    let content_width = column_width.unwrap_or(content_width);
    let mut measured_table = table.clone();
    let measure = measure_table(&mut measured_table, content_width, config)?;
    if let Some(mut zone) = table_floating_zone(
        table,
        &measure,
        content_width,
        column_width.filter(|_| allow_side_switch),
    ) {
        (zone.left_margin, zone.right_margin) =
            clamp_margins(zone.left_margin, zone.right_margin, content_width);
        zones.push(AnchoredFloatingZone {
            zone,
            anchor_block_index: block_index,
            margin_relative: false,
        });
    }
    Ok(())
}

fn table_floating_zone(
    table: &TableBlock,
    measure: &TableExtent,
    content_width: f64,
    column_width: Option<f64>,
) -> Option<FloatingZone> {
    let floating = table.floating.as_ref()?;
    let x = if let Some(value) = floating.tblp_x {
        value
    } else {
        match floating.tblp_x_spec.as_deref() {
            Some("right" | "outside") => content_width - measure.total_width,
            Some("center") => (content_width - measure.total_width) / 2.0,
            Some("left" | "inside") => 0.0,
            _ if table.justification.as_deref() == Some("center") => {
                (content_width - measure.total_width) / 2.0
            }
            _ if table.justification.as_deref() == Some("right") => {
                content_width - measure.total_width
            }
            _ => 0.0,
        }
    };
    Some(table_floating_zone_at_x(
        floating,
        measure,
        content_width,
        x,
        column_width,
    ))
}

fn table_floating_zone_at_x(
    floating: &FloatingTablePosition,
    measure: &TableExtent,
    content_width: f64,
    x: f64,
    column_width: Option<f64>,
) -> FloatingZone {
    let margin_right_of_table = x + measure.total_width + floating.right_from_text.unwrap_or(12.0);
    let margin_left_of_table = content_width - x + floating.left_from_text.unwrap_or(12.0);
    let main_text_on_right = x < content_width / 2.0;
    let text_on_right = column_width
        .filter(|width| width.is_finite() && *width > 0.0 && *width == content_width)
        .filter(|_| {
            matches!(
                floating.horz_anchor.as_deref(),
                None | Some("text" | "margin")
            ) && !matches!(floating.tblp_x_spec.as_deref(), Some("inside" | "outside"))
                && match floating.tblp_x {
                    Some(offset) => offset.is_finite(),
                    None => matches!(
                        floating.tblp_x_spec.as_deref(),
                        Some("left" | "right" | "center")
                    ),
                }
        })
        .filter(|width| measure.total_width > *width / 2.0)
        // Only where the side main picks leaves no room at all, so its text
        // runs full width under the table.
        .filter(|width| {
            let main_margin = if main_text_on_right {
                margin_right_of_table
            } else {
                margin_left_of_table
            };
            main_margin >= width.max(1.0)
        })
        .and_then(|width| {
            let (left_space, right_space) =
                table_wrap_gaps(floating, measure.total_width, width, x);
            (left_space >= MIN_WRAP_SEGMENT_WIDTH || right_space >= MIN_WRAP_SEGMENT_WIDTH)
                .then_some(right_space >= left_space)
        })
        .unwrap_or(main_text_on_right);
    let (left_margin, right_margin) = if text_on_right {
        (margin_right_of_table, 0.0)
    } else {
        (0.0, margin_left_of_table)
    };
    let top_y = floating.tblp_y.unwrap_or(0.0);
    FloatingZone {
        left_margin,
        right_margin,
        top_y: top_y - floating.top_from_text.unwrap_or(0.0),
        bottom_y: top_y + measure.total_height + floating.bottom_from_text.unwrap_or(0.0),
        segments: Vec::new(),
        full_width_block: false,
    }
}

fn extract_text_box_zone(
    text_box: &TextBoxBlock,
    block_index: usize,
    content_width: f64,
    page_geometry: Option<&FloatPageGeometry>,
    zones: &mut Vec<AnchoredFloatingZone>,
) {
    if text_box.display_mode.as_deref() != Some("float")
        && !matches!(
            text_box.wrap_type.as_deref(),
            Some("square" | "tight" | "through" | "behind" | "inFront" | "topAndBottom")
        )
    {
        return;
    }
    if matches!(text_box.wrap_type.as_deref(), Some("behind" | "inFront")) {
        return;
    }
    let height = text_box.height.unwrap_or(0.0);
    if text_box.width <= 0.0 || height <= 0.0 {
        return;
    }
    let margin_relative = is_margin_relative(text_box.position.as_ref());
    if text_box.wrap_type.as_deref() == Some("topAndBottom") {
        let raw_top = anchored_vertical_top(text_box.position.as_ref(), height, page_geometry);
        let bottom_y = raw_top + height + text_box.dist_bottom.unwrap_or(0.0);
        if bottom_y <= 0.0 {
            return;
        }
        zones.push(AnchoredFloatingZone {
            zone: FloatingZone {
                left_margin: 0.0,
                right_margin: 0.0,
                top_y: (raw_top - text_box.dist_top.unwrap_or(0.0)).max(0.0),
                bottom_y,
                segments: Vec::new(),
                full_width_block: true,
            },
            anchor_block_index: block_index,
            margin_relative,
        });
        return;
    }
    let top_y = text_box
        .position
        .as_ref()
        .and_then(|value| value.vertical.as_ref())
        .and_then(|value| value.pos_offset)
        .map_or(0.0, emu_to_pixels);
    let (left_margin, right_margin) = anchored_margins(
        text_box.position.as_ref(),
        text_box.css_float.as_deref(),
        text_box.width,
        text_box.dist_left.unwrap_or(12.0),
        text_box.dist_right.unwrap_or(12.0),
        content_width,
    );
    if left_margin <= 0.0 && right_margin <= 0.0 {
        return;
    }
    zones.push(AnchoredFloatingZone {
        zone: FloatingZone {
            left_margin,
            right_margin,
            top_y: top_y - text_box.dist_top.unwrap_or(0.0),
            bottom_y: top_y + height + text_box.dist_bottom.unwrap_or(0.0),
            segments: Vec::new(),
            full_width_block: false,
        },
        anchor_block_index: block_index,
        margin_relative,
    });
}

fn anchored_margins(
    position: Option<&ImageRunPosition>,
    css_float: Option<&str>,
    width: f64,
    dist_left: f64,
    dist_right: f64,
    content_width: f64,
) -> (f64, f64) {
    let horizontal = position.and_then(|value| value.horizontal.as_ref());
    let (left, right) = if horizontal.and_then(|value| value.align.as_deref()) == Some("left") {
        (width + dist_right, 0.0)
    } else if horizontal.and_then(|value| value.align.as_deref()) == Some("right") {
        (0.0, width + dist_left)
    } else if let Some(offset) = horizontal.and_then(|value| value.pos_offset) {
        let x = emu_to_pixels(offset);
        if x < content_width / 2.0 {
            (x + width + dist_right, 0.0)
        } else {
            (0.0, content_width - x + dist_left)
        }
    } else if css_float == Some("left") {
        (width + dist_right, 0.0)
    } else if css_float == Some("right") {
        (0.0, width + dist_left)
    } else {
        (0.0, 0.0)
    };
    clamp_margins(left, right, content_width)
}

fn clamp_margins(left: f64, right: f64, content_width: f64) -> (f64, f64) {
    let width = content_width.max(1.0);
    let left = left.max(0.0);
    let right = right.max(0.0);
    if left >= width || right >= width || left + right >= width {
        (0.0, 0.0)
    } else {
        (left, right)
    }
}

fn is_margin_relative(position: Option<&ImageRunPosition>) -> bool {
    matches!(
        position
            .and_then(|value| value.vertical.as_ref())
            .and_then(|value| value.relative_to.as_deref()),
        Some("margin" | "page")
    )
}

fn anchored_vertical_top(
    position: Option<&ImageRunPosition>,
    height: f64,
    geometry: Option<&FloatPageGeometry>,
) -> f64 {
    let Some(vertical) = position.and_then(|value| value.vertical.as_ref()) else {
        return 0.0;
    };
    let page_height = geometry.map_or(0.0, |value| value.page_height);
    let margin_top = geometry.map_or(0.0, |value| value.margin_top);
    let content_height = geometry.map_or(0.0, |value| value.content_height);
    let (base, size) = match vertical.relative_to.as_deref() {
        Some("paragraph" | "line") => (0.0, 0.0),
        Some("page") => (-margin_top, page_height),
        Some("topMargin") => (-margin_top, margin_top),
        Some("bottomMargin") => (content_height, margin_top),
        _ => (0.0, content_height),
    };
    match vertical.align.as_deref() {
        Some("top") => base,
        Some("center") if size != 0.0 => base + (size - height) / 2.0,
        Some("bottom") if size != 0.0 => base + size - height,
        _ if vertical.pos_offset.is_some() => {
            base + emu_to_pixels(vertical.pos_offset.unwrap_or(0.0))
        }
        _ if matches!(vertical.relative_to.as_deref(), Some("paragraph" | "line")) => 0.0,
        _ => base,
    }
}

fn emu_to_pixels(value: f64) -> f64 {
    value / 9_525.0
}

fn measure_shape(
    shape: &mut ShapeBlock,
    config: &MeasurementConfig,
    in_table_cell: bool,
) -> Result<ShapeExtent, String> {
    let properties = shape.text_body_properties.as_ref();
    let stroke = shape
        .stroke
        .as_ref()
        .and_then(|stroke| ShapeStrokeIn::deserialize(stroke).ok());
    let [left, right, top, bottom] = shape_text_insets(properties, stroke.as_ref());
    let vertical = properties
        .and_then(|properties| properties.get("vertical"))
        .and_then(Value::as_str);
    let inner_width = if matches!(vertical, Some("vertical" | "vertical270")) {
        shape.height - top - bottom
    } else {
        shape.width - left - right
    }
    .max(1.0);
    let inner_width = if properties
        .and_then(|properties| properties.get("wrap"))
        .and_then(Value::as_str)
        == Some("none")
    {
        1_000_000.0
    } else {
        inner_width
    };
    let context = ParagraphMeasureContext {
        in_table_cell,
        ..Default::default()
    };
    let inner_measures = shape
        .inner_text
        .as_mut()
        .map(|paragraphs| {
            paragraphs
                .iter_mut()
                .map(|paragraph| {
                    measure_inline_shape_text(paragraph, config, in_table_cell)?;
                    measure_paragraph_with_context(paragraph, inner_width, config, context)
                })
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    shape.inner_measures = Some(inner_measures.clone());
    for child in &mut shape.children {
        measure_shape(child, config, in_table_cell)?;
    }
    Ok(ShapeExtent {
        width: shape.width,
        height: shape.height,
        inner_measures: Some(inner_measures),
    })
}

fn measure_cell_blocks_with_table_floats(
    blocks: &mut [LayoutBlock],
    content_width: f64,
    measurement: TableCellMeasurement<'_>,
) -> Result<Vec<BlockExtent>, String> {
    let config = measurement.config;
    let mut measured = Vec::with_capacity(blocks.len());
    let mut zones = Vec::new();
    let mut y = 0.0_f64;
    let mut previous_after = 0.0_f64;
    for block in blocks {
        let spacing = match &*block {
            LayoutBlock::Paragraph(paragraph) => paragraph
                .attrs
                .as_ref()
                .and_then(|attrs| attrs.spacing.as_ref()),
            _ => None,
        };
        let before = spacing.and_then(|spacing| spacing.before).unwrap_or(0.0);
        let after = spacing.and_then(|spacing| spacing.after).unwrap_or(0.0);
        // `y` tracks the paragraph's top, space-before included, which is the
        // origin the measurer probes float zones from.
        y += (previous_after - before).max(0.0);
        let extent = match &mut *block {
            LayoutBlock::Paragraph(paragraph) => {
                let context = ParagraphMeasureContext {
                    floating_zones: (!zones.is_empty()).then_some(zones.as_slice()),
                    cumulative_y: y,
                    ..ParagraphMeasureContext::TABLE_CELL
                };
                measure_inline_shape_text(paragraph, config, context.in_table_cell)?;
                BlockExtent::Paragraph(measure_paragraph_with_context(
                    paragraph,
                    content_width,
                    config,
                    context,
                )?)
            }
            _ => measurement.measure_block(
                block,
                content_width,
                true,
                ParagraphMeasureContext::TABLE_CELL,
            )?,
        };
        if let (LayoutBlock::Table(table), BlockExtent::Table(measure)) = (&*block, &extent)
            && let Some(floating) = table.floating.as_ref()
            && nested_table_float_offset(table.floating.as_ref()).is_some()
        {
            let x = nested_table_horizontal_offset(
                Some(floating),
                table.justification.as_deref(),
                table.indent,
                table.compatibility_mode,
                table.cell_margin_left,
                measure.total_width,
                content_width,
            );
            let mut zone = table_floating_zone_at_x(floating, measure, content_width, x, None);
            zone.top_y += y;
            zone.bottom_y += y;
            zones.push(zone);
        } else {
            y += extent_height(&extent) - after;
        }
        previous_after = after;
        measured.push(extent);
    }
    Ok(measured)
}

/// The width a paragraph wants when nothing forces it to wrap: its widest
/// typeset line plus the indents that sit beside it.
fn paragraph_content_width(
    paragraph: &crate::docx_layout::types::ParagraphBlock,
    budget: f64,
    config: &MeasurementConfig,
) -> Result<f64, String> {
    let indent = paragraph
        .attrs
        .as_ref()
        .and_then(|attrs| attrs.indent.as_ref());
    let extent = measure_paragraph_with_context(
        paragraph,
        budget,
        config,
        ParagraphMeasureContext::TABLE_CELL,
    )?;
    if let Some(marker) = extent
        .lines
        .first()
        .and_then(|line| line.inline_list_marker.as_ref())
    {
        let edge = |value: Option<f64>| value.unwrap_or(0.0);
        let first_line = indent.map_or(0.0, |indent| edge(indent.first_line));
        let sides = indent.map_or(0.0, |indent| edge(indent.left) + edge(indent.right));
        let first_line_advance = first_line + marker.advance;
        return Ok(extent
            .lines
            .iter()
            .enumerate()
            .map(|(index, line)| {
                sides + line.width + if index == 0 { first_line_advance } else { 0.0 }
            })
            .fold(0.0_f64, f64::max));
    }

    let edge = |value: Option<f64>| value.unwrap_or(0.0).max(0.0);
    let first_line = indent.map_or(0.0, |indent| edge(indent.first_line));
    let widest = extent
        .lines
        .iter()
        .enumerate()
        .map(|(index, line)| line.width + if index == 0 { first_line } else { 0.0 })
        .fold(0.0_f64, f64::max);
    Ok(widest + indent.map_or(0.0, |indent| edge(indent.left) + edge(indent.right)))
}

/// Per-column widest unwrapped content, for `columns` only; every other entry
/// stays zero so [`grow_content_sized_columns`] leaves it alone.
fn column_content_maximums(
    table: &TableBlock,
    columns: &[usize],
    content_width: f64,
    config: &MeasurementConfig,
) -> Result<Vec<f64>, String> {
    let mut maximums = vec![0.0_f64; count_table_columns(table)];
    for entry in resolve_cell_grid(table) {
        if entry.col_span != 1 || !columns.contains(&entry.column_index) {
            continue;
        }
        let Some(cell) = table
            .rows
            .get(entry.row_index)
            .and_then(|row| row.cells.get(entry.cell_index))
        else {
            continue;
        };
        let left = cell
            .padding
            .as_ref()
            .map_or(DEFAULT_CELL_PADDING_X, |padding| padding.left);
        let right = cell
            .padding
            .as_ref()
            .map_or(DEFAULT_CELL_PADDING_X, |padding| padding.right);
        let budget = (content_width - left - right).max(1.0);
        let mut widest = 0.0_f64;
        for block in &cell.blocks {
            if let LayoutBlock::Paragraph(paragraph) = block {
                widest = widest.max(paragraph_content_width(paragraph, budget, config)?);
            }
        }
        if widest > 0.0
            && let Some(slot) = maximums.get_mut(entry.column_index)
        {
            *slot = slot.max(widest + left + right);
        }
    }
    Ok(maximums)
}

fn cell_content_widths(
    cell: &crate::docx_layout::types::TableCell,
    content_width: f64,
    config: &MeasurementConfig,
) -> Option<(f64, f64)> {
    if matches!(cell.text_direction.as_deref(), Some("btLr" | "tbRl")) {
        return None;
    }
    let padding = cell
        .padding
        .as_ref()
        .map_or(2.0 * DEFAULT_CELL_PADDING_X, |padding| {
            padding.left + padding.right
        });
    let content_width = (content_width - padding).max(1.0);
    let mut minimum = 0.0_f64;
    let mut maximum = 0.0_f64;
    for block in &cell.blocks {
        let widths = match block {
            LayoutBlock::Paragraph(paragraph) => {
                if !painted_indent_matches(paragraph)
                    || paragraph.runs.iter().any(
                        |run| matches!(run, crate::docx_layout::types::Run::Image(image) if floating_image_run(image)),
                    )
                {
                    return None;
                }
                crate::docx_layout::typed_measure::intrinsic_widths(paragraph, content_width, config)?
            }
            LayoutBlock::Table(_) => return None,
            LayoutBlock::Image(image) if image.anchor.is_none() => (image.width, image.width),
            LayoutBlock::Shape(shape) if !anchored_shape(shape) => (shape.width, shape.width),
            LayoutBlock::Image(_) | LayoutBlock::Shape(_) => return None,
            LayoutBlock::Chart(chart) => (chart.width, chart.width),
            LayoutBlock::TextBox(text_box) => (text_box.width, text_box.width),
            LayoutBlock::Reserved(reserved) => {
                let width = reserved.width.unwrap_or_default();
                (width, width)
            }
            _ => continue,
        };
        minimum = minimum.max(widths.0);
        maximum = maximum.max(widths.1);
    }
    Some((minimum + padding, maximum + padding))
}

/// Whether painting and intrinsic sizing agree for the paragraph's indents.
fn painted_indent_matches(paragraph: &crate::docx_layout::types::ParagraphBlock) -> bool {
    let Some(attrs) = paragraph.attrs.as_ref() else {
        return true;
    };
    let Some(indent) = attrs.indent.as_ref() else {
        return true;
    };
    let left = indent.left.unwrap_or(0.0);
    let right = indent.right.unwrap_or(0.0);
    let hanging = indent.hanging.unwrap_or(0.0);
    if [left, right, indent.first_line.unwrap_or(0.0), hanging]
        .iter()
        .any(|value| *value < 0.0)
    {
        return false;
    }
    if hanging == 0.0 {
        return true;
    }
    let marker = attrs.list_marker_hidden != Some(true)
        && attrs
            .list_marker
            .as_ref()
            .is_some_and(|marker| !marker.is_empty());
    let covers = |leading: f64| leading > 0.0 && !(marker && hanging > leading);
    let may_be_rtl = attrs.bidi == Some(true)
        || paragraph
            .runs
            .iter()
            .any(|run| matches!(run, crate::docx_layout::types::Run::Text(text) if text.fmt.rtl == Some(true)));
    covers(left) && (!may_be_rtl || covers(right))
}

/// Floating drawings paint at their own width, which intrinsic sizing doesn't see.
fn floating_image_run(image: &crate::docx_layout::types::ImageRun) -> bool {
    image.display_mode.as_deref() == Some("float")
        || matches!(
            image.wrap_type.as_deref(),
            Some("square" | "tight" | "through" | "behind" | "inFront")
        )
}

/// The drawn left border that painting insets a first-column cell's content by
/// without narrowing it, so intrinsic widths can't size that cell.
fn left_border_inset(cell: &crate::docx_layout::types::TableCell) -> f64 {
    cell.borders
        .as_ref()
        .and_then(|borders| borders.left.as_ref())
        .filter(|border| {
            !matches!(border.style.as_deref(), Some("none" | "nil")) && border.width != Some(0.0)
        })
        .map_or(0.0, |border| border.width.unwrap_or(1.0))
        .max(0.0)
}

fn table_content_widths(
    table: &TableBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Option<Vec<Vec<Option<(f64, f64)>>>> {
    if !matches!(
        table
            .width_algorithm
            .as_deref()
            .or(table.layout_mode.as_deref())
            .or(table.table_layout.as_deref()),
        Some("fixed" | "autofit")
    ) {
        return None;
    }
    if table
        .rows
        .iter()
        .any(|row| row.cells.iter().any(|cell| cell.grid_start.is_some()))
    {
        return None;
    }
    Some(
        table
            .rows
            .iter()
            .map(|row| {
                row.cells
                    .iter()
                    .enumerate()
                    .map(|(cell_index, cell)| {
                        if (cell_index == 0 || table.bidi == Some(true))
                            && left_border_inset(cell) > 0.0
                        {
                            return None;
                        }
                        cell_content_widths(cell, content_width, config).map(
                            |(minimum, maximum)| {
                                (
                                    cell.min_content_width.unwrap_or(minimum),
                                    cell.max_content_width.unwrap_or(maximum),
                                )
                            },
                        )
                    })
                    .collect()
            })
            .collect(),
    )
}

/// Measures every cell's blocks at its columns' width, a rotated cell at its
/// row's height; heights stay zero for the caller to settle.
fn measure_table_cells(
    table: &mut TableBlock,
    grid: &[ResolvedGridCell],
    column_widths: &[f64],
    content_width: f64,
    target_width: f64,
    unknown: bool,
    measurement: TableCellMeasurement<'_>,
) -> Result<Vec<TableRowExtent>, String> {
    let config = measurement.config;
    let mut rows = Vec::with_capacity(table.rows.len());

    for (row_index, row) in table.rows.iter_mut().enumerate() {
        let mut cells = Vec::with_capacity(row.cells.len());
        for (cell_index, cell) in row.cells.iter_mut().enumerate() {
            let resolved = grid
                .binary_search_by_key(&(row_index, cell_index), |entry| {
                    (entry.row_index, entry.cell_index)
                })
                .ok()
                .map(|index| &grid[index]);
            let column_index = resolved.map_or(0, |entry| entry.column_index);
            let col_span = cell.col_span.unwrap_or(1.0).max(1.0) as usize;
            let mut cell_width = column_widths
                .iter()
                .skip(column_index)
                .take(col_span)
                .sum::<f64>();
            if cell_width == 0.0 {
                cell_width = if unknown {
                    cell.width.filter(|width| *width > 0.0).or_else(|| {
                        legacy_preferred_width_px(
                            None,
                            cell.width_value,
                            cell.width_type.as_deref(),
                            target_width,
                            None,
                        )
                    })
                } else {
                    preferred_width_px(
                        cell.preferred_width.as_ref(),
                        cell.width_value,
                        cell.width_type.as_deref(),
                        target_width,
                        cell.width,
                    )
                }
                .unwrap_or(100.0);
            }
            let left = cell
                .padding
                .as_ref()
                .map_or(DEFAULT_CELL_PADDING_X, |padding| padding.left);
            let right = cell
                .padding
                .as_ref()
                .map_or(DEFAULT_CELL_PADDING_X, |padding| padding.right);
            let rotated = is_rotated(cell);
            let measure_width = if rotated {
                let padding = cell
                    .padding
                    .as_ref()
                    .map_or(0.0, |padding| padding.top + padding.bottom);
                row.height.unwrap_or(content_width) - padding
            } else {
                cell_width - left - right
            };
            let mut measures =
                measurement.measure_cell(&mut cell.blocks, measure_width.max(1.0))?;
            if rotated
                && (config.font_chains.values().all(Vec::is_empty)
                    || config
                        .font_chains
                        .contains_key("@betteroffice/fonts/coverage"))
            {
                for (block, measure) in cell.blocks.iter().zip(&mut measures) {
                    if let (LayoutBlock::Paragraph(paragraph), BlockExtent::Paragraph(extent)) =
                        (block, measure)
                        && extent
                            .lines
                            .iter()
                            .any(|line| line.synthetic_fallback == Some(true))
                    {
                        *extent = synthetic_paragraph_extent(paragraph, measure_width.max(1.0));
                    }
                }
            }
            cells.push(TableCellExtent {
                blocks: measures,
                width: cell_width,
                height: 0.0,
                col_span: cell.col_span,
                row_span: cell.row_span,
            });
        }
        rows.push(TableRowExtent { cells, height: 0.0 });
    }
    Ok(rows)
}

/// Whether a line of some measured cell paragraph starts inside a word.
fn table_breaks_inside_a_word(table: &TableBlock, rows: &[TableRowExtent]) -> bool {
    table.rows.iter().zip(rows).any(|(row, measured)| {
        row.cells
            .iter()
            .zip(&measured.cells)
            .any(|(cell, extent)| cell_breaks_inside_a_word(cell, extent))
    })
}

fn cell_breaks_inside_a_word(cell: &crate::docx_layout::types::TableCell, extent: &TableCellExtent) -> bool {
    !is_rotated(cell)
        && cell
            .blocks
            .iter()
            .zip(&extent.blocks)
            .any(|pair| match pair {
                (LayoutBlock::Paragraph(paragraph), BlockExtent::Paragraph(extent)) => {
                    starts_a_line_inside_a_word(paragraph, extent)
                }
                _ => false,
            })
}

/// Whether a line of `extent` starts where the paragraph's text offers no
/// line break: inside a word too wide for the line, or at the seam of two
/// runs that split one word.
fn starts_a_line_inside_a_word(paragraph: &ParagraphBlock, extent: &ParagraphExtent) -> bool {
    let text = |index: usize| match paragraph.runs.get(index) {
        Some(Run::Text(run)) if !run.text.is_empty() => Some(run.text.as_str()),
        _ => None,
    };
    let mut cursor = (usize::MAX, 0usize, 0usize);
    let mut opportunities: (usize, Vec<usize>) = (usize::MAX, Vec::new());
    extent.lines.iter().skip(1).any(|line| {
        let Some(current) = text(line.head_run) else {
            return false;
        };
        if cursor.0 != line.head_run || cursor.2 > line.head_char {
            cursor = (line.head_run, 0, 0);
        }
        let (_, mut byte, mut units) = cursor;
        while units < line.head_char {
            let Some(character) = current[byte..].chars().next() else {
                break;
            };
            units += character.len_utf16();
            byte += character.len_utf8();
        }
        cursor = (line.head_run, byte, units);
        let Some(character) = current[byte..]
            .chars()
            .next()
            .filter(|_| units == line.head_char)
        else {
            return false;
        };
        let Some(before) = current[..byte].chars().next_back() else {
            let previous = paragraph.runs[..line.head_run]
                .iter()
                .rev()
                .find(|candidate| !matches!(candidate, Run::Text(run) if run.text.is_empty()));
            return matches!(previous, Some(Run::Text(previous)) if previous
                .text
                .chars()
                .next_back()
                .is_some_and(|last| !exav_office_base::ooxml_text::break_allowed_between(last, character)));
        };
        if breaking_space(before)
            || breaking_space(character)
            || word_hyphen_break(&current[..byte], character)
        {
            return false;
        }
        if opportunities.0 != line.head_run {
            opportunities = (
                line.head_run,
                exav_office_base::ooxml_text::break_opportunities(current)
                    .iter()
                    .map(|opportunity| opportunity.byte_index)
                    .collect(),
            );
        }
        opportunities.1.binary_search(&byte).is_err()
    })
}

fn word_hyphen_break(prefix: &str, next: char) -> bool {
    next.is_ascii_digit()
        && prefix
            .strip_suffix('-')
            .and_then(|text| text.chars().next_back())
            .is_some_and(|c| !c.is_whitespace())
}

/// Whitespace a line may break at; no-break spaces keep their word together.
fn breaking_space(character: char) -> bool {
    character.is_whitespace() && !matches!(character, '\u{00A0}' | '\u{2007}' | '\u{202F}')
}

/// The narrowest width that holds the widest word of the cell at `entry`,
/// margins included: `Some(None)` when the cell holds anything but
/// paragraphs, `None` when the entry names no cell. A rotated cell's lines
/// wrap along its row, so it asks for no room: it holds its stacked lines up
/// to its current width.
fn cell_content_minimum(
    table: &TableBlock,
    entry: &ResolvedGridCell,
    rows: &[TableRowExtent],
    content_width: f64,
    config: &MeasurementConfig,
) -> Option<Option<f64>> {
    let cell = table
        .rows
        .get(entry.row_index)
        .and_then(|row| row.cells.get(entry.cell_index))?;
    let padding = cell_horizontal_padding(cell);
    if is_rotated(cell) {
        return Some(
            rows.get(entry.row_index)
                .and_then(|row| row.cells.get(entry.cell_index))
                .map(|measured| {
                    (measured.blocks.iter().map(extent_height).sum::<f64>() + padding)
                        .min(measured.width)
                }),
        );
    }
    let content = cell
        .blocks
        .iter()
        .try_fold(0.0_f64, |widest, block| match block {
            LayoutBlock::Paragraph(paragraph) => {
                crate::docx_layout::typed_measure::min_content_width(paragraph, content_width, config)
                    .map(|width| widest.max(width))
            }
            _ => None,
        });
    Some(content.map(|content| content + padding))
}

/// Whether a cell spanning several columns breaks a line inside a word in
/// `after` where it did not in `before`, or, rotated, no longer holds its
/// stacked lines.
fn spanning_cell_newly_breaks_a_word(
    table: &TableBlock,
    grid: &[ResolvedGridCell],
    before: (&[f64], &[TableRowExtent]),
    after: (&[f64], &[TableRowExtent]),
) -> bool {
    fn measured<'a>(
        rows: &'a [TableRowExtent],
        entry: &ResolvedGridCell,
    ) -> Option<&'a TableCellExtent> {
        rows.get(entry.row_index)
            .and_then(|row| row.cells.get(entry.cell_index))
    }
    grid.iter().filter(|entry| entry.col_span > 1).any(|entry| {
        let Some(cell) = table
            .rows
            .get(entry.row_index)
            .and_then(|row| row.cells.get(entry.cell_index))
        else {
            return false;
        };
        if is_rotated(cell) {
            let overflows = |(widths, rows): (&[f64], &[TableRowExtent])| {
                let span: f64 = widths
                    .iter()
                    .skip(entry.column_index)
                    .take(entry.col_span)
                    .sum();
                measured(rows, entry).is_some_and(|extent| {
                    extent.blocks.iter().map(extent_height).sum::<f64>()
                        + cell_horizontal_padding(cell)
                        > span
                })
            };
            return overflows(after) && !overflows(before);
        }
        cell.blocks.iter().enumerate().any(|(index, block)| {
            let LayoutBlock::Paragraph(paragraph) = block else {
                return false;
            };
            let breaks = |rows: &[TableRowExtent]| {
                matches!(
                    measured(rows, entry).and_then(|extent| extent.blocks.get(index)),
                    Some(BlockExtent::Paragraph(extent))
                        if starts_a_line_inside_a_word(paragraph, extent)
                )
            };
            breaks(after.1) && !breaks(before.1)
        })
    })
}

fn cell_horizontal_padding(cell: &crate::docx_layout::types::TableCell) -> f64 {
    cell.padding
        .as_ref()
        .map_or(2.0 * DEFAULT_CELL_PADDING_X, |padding| {
            padding.left + padding.right
        })
}

/// Per column, the narrowest width that holds the widest word of every cell
/// sitting in that column alone, margins included; a rotated cell holds its
/// stacked lines up to its current width. A column that holds anything but paragraphs, or that only
/// spanning cells cover, is pinned with NaN.
fn column_content_minimums(
    table: &TableBlock,
    grid: &[ResolvedGridCell],
    rows: &[TableRowExtent],
    content_width: f64,
    config: &MeasurementConfig,
) -> Vec<f64> {
    let count = count_table_columns(table);
    let mut minimums = vec![f64::NAN; count];
    let mut pinned = vec![false; count];
    for entry in grid {
        if entry.col_span != 1 || entry.column_index >= count {
            continue;
        }
        let column = entry.column_index;
        match cell_content_minimum(table, entry, rows, content_width, config) {
            Some(Some(width)) => {
                minimums[column] = if minimums[column].is_nan() {
                    width
                } else {
                    minimums[column].max(width)
                };
            }
            Some(None) => pinned[column] = true,
            None => {}
        }
    }
    for (minimum, pinned) in minimums.iter_mut().zip(pinned) {
        if pinned {
            *minimum = f64::NAN;
        }
    }
    minimums
}

/// Tables nested deeper than this are measured once.
const MAX_REMEASURED_DEPTH: u8 = 3;

#[derive(Clone, Copy)]
struct TableCellMeasurement<'a> {
    config: &'a MeasurementConfig,
    suppress_contextual_spacing: bool,
    depth: u8,
}

impl TableCellMeasurement<'_> {
    fn measure_block(
        self,
        block: &mut LayoutBlock,
        width: f64,
        apply_compat_shift: bool,
        context: ParagraphMeasureContext<'_>,
    ) -> Result<BlockExtent, String> {
        match block {
            LayoutBlock::Table(table) => {
                measure_table_with_compat_shift(table, width, self, apply_compat_shift)
                    .map(BlockExtent::Table)
            }
            _ => measure_block_with_context(block, width, self.config, context),
        }
    }

    fn for_cell(self, blocks: &[LayoutBlock]) -> Self {
        Self {
            suppress_contextual_spacing: self.suppress_contextual_spacing
                && !blocks.iter().any(
                    |block| matches!(block, LayoutBlock::Table(table) if table.floating.is_some()),
                ),
            depth: self.depth.saturating_add(1),
            ..self
        }
    }

    fn measure_cell(
        self,
        blocks: &mut [LayoutBlock],
        width: f64,
    ) -> Result<Vec<BlockExtent>, String> {
        let measurement = self.for_cell(blocks);
        if cell_wraps_nested_table(blocks) {
            measure_cell_blocks_with_table_floats(blocks, width, measurement)
        } else {
            blocks
                .iter_mut()
                .map(|block| {
                    measurement.measure_block(
                        block,
                        width,
                        true,
                        ParagraphMeasureContext::TABLE_CELL,
                    )
                })
                .collect()
        }
    }
}

fn cell_wraps_nested_table(blocks: &[LayoutBlock]) -> bool {
    blocks.iter().any(|block| {
        matches!(block, LayoutBlock::Table(table)
            if nested_table_float_offset(table.floating.as_ref()).is_some())
    })
}

fn measure_table(
    table: &mut TableBlock,
    content_width: f64,
    config: &MeasurementConfig,
) -> Result<TableExtent, String> {
    let measurement = TableCellMeasurement {
        config,
        suppress_contextual_spacing: true,
        depth: 0,
    };
    measure_table_with_compat_shift(table, content_width, measurement, true)
}

fn measure_table_with_compat_shift(
    table: &mut TableBlock,
    content_width: f64,
    measurement: TableCellMeasurement<'_>,
    apply_compat_shift: bool,
) -> Result<TableExtent, String> {
    let config = measurement.config;
    let cells: usize = table.rows.iter().map(|row| row.cells.len() + 1).sum();
    exav_office_base::shim::guard::check(200 * cells as u64).map_err(|spent| spent.to_string())?;
    for row in &mut table.rows {
        for cell in &mut row.cells {
            crate::docx_layout::paragraph_spacing::apply_list_auto_spacing_blocks(&mut cell.blocks);
        }
    }
    let percentage_basis = if apply_compat_shift {
        table_percentage_basis(table, content_width)
    } else {
        content_width
    };
    let content_widths = table_content_widths(table, content_width, config);
    let unknown = has_unknown_content_widths(table, content_widths.as_deref());
    let explicit_width = if unknown {
        legacy_preferred_width_px(
            None,
            table.width,
            table.width_type.as_deref(),
            percentage_basis,
            None,
        )
    } else {
        preferred_width_px(
            table.preferred_width.as_ref(),
            table.width,
            table.width_type.as_deref(),
            percentage_basis,
            None,
        )
    };
    let (mut column_widths, content_fitted) =
        resolve_content_fitted_column_widths_with_percentage_basis(
            table,
            content_width,
            percentage_basis,
            content_widths.as_deref(),
        );
    let content_sized = if content_fitted {
        Vec::new()
    } else {
        content_sized_columns(table, content_width, &column_widths)
    };
    if !content_sized.is_empty() {
        let maximums = column_content_maximums(table, &content_sized, content_width, config)?;
        grow_content_sized_columns(table, content_width, &maximums, &mut column_widths);
    }
    let resolved_total: f64 = column_widths.iter().sum();
    let target_width = if unknown {
        explicit_width.unwrap_or(content_width)
    } else if resolved_total > 0.0 {
        resolved_total
    } else {
        explicit_width.unwrap_or(content_width)
    };
    let grid = resolve_cell_grid(table);
    let mut rows = measure_table_cells(
        table,
        &grid,
        &column_widths,
        content_width,
        target_width,
        unknown,
        measurement,
    )?;
    let remeasures = measurement.depth < MAX_REMEASURED_DEPTH;
    if remeasures
        && !content_fitted
        && fits_columns_to_words(table)
        && table_breaks_inside_a_word(table, &rows)
    {
        let before = column_widths.clone();
        if widen_columns_to_minimums(
            &mut column_widths,
            &column_content_minimums(table, &grid, &rows, content_width, config),
        ) {
            let widened = measure_table_cells(
                table,
                &grid,
                &column_widths,
                content_width,
                target_width,
                unknown,
                measurement,
            )?;
            if spanning_cell_newly_breaks_a_word(
                table,
                &grid,
                (&before, &rows),
                (&column_widths, &widened),
            ) {
                column_widths = before;
            } else {
                rows = widened;
            }
        }
    }

    let mut exact = vec![false; rows.len()];
    for (row_index, measured_row) in rows.iter_mut().enumerate() {
        let source_row = &table.rows[row_index];
        let mut max_height = 0.0_f64;
        let mut max_padding_height = 0.0_f64;
        let mut max_border_height = 0.0_f64;
        for (cell_index, measured_cell) in measured_row.cells.iter_mut().enumerate() {
            let source_cell = &source_row.cells[cell_index];
            let has_table_floats = cell_wraps_nested_table(&source_cell.blocks);
            let blocks = source_cell.blocks.iter().zip(&measured_cell.blocks);
            let suppress_contextual_spacing = measurement
                .for_cell(&source_cell.blocks)
                .suppress_contextual_spacing
                && blocks.clone().all(|(block, measure)| {
                    let (LayoutBlock::Paragraph(paragraph), BlockExtent::Paragraph(extent)) =
                        (block, measure)
                    else {
                        return true;
                    };
                    cell_paragraph_covers_placement(
                        paragraph,
                        extent,
                        table_cell_block_height(block, measure),
                    )
                });
            let mut content_height = 0.0_f64;
            let mut previous_after = 0.0_f64;
            let mut previous_paragraph = None;
            let mut float_bottom = 0.0_f64;
            for (block, measure) in blocks {
                let preceding = previous_paragraph.take();
                if let (LayoutBlock::Table(table), BlockExtent::Table(extent)) = (block, measure)
                    && let Some(offset) = nested_table_float_offset(table.floating.as_ref())
                {
                    content_height += previous_after;
                    float_bottom = float_bottom.max(content_height + offset + extent.total_height);
                    previous_after = 0.0;
                    continue;
                }
                if let LayoutBlock::Shape(shape) = block
                    && crate::docx_layout::cell_layout::cell_overlay_drawing(
                        shape.position.is_some(),
                        shape.wrap_type.as_deref(),
                    )
                {
                    continue;
                }
                let visual = if has_table_floats {
                    extent_height(measure)
                } else {
                    table_cell_block_height(block, measure)
                };
                let spacing = match block {
                    LayoutBlock::Paragraph(paragraph) => paragraph
                        .attrs
                        .as_ref()
                        .and_then(|attrs| attrs.spacing.as_ref()),
                    _ => None,
                };
                let before = spacing.and_then(|value| value.before).unwrap_or(0.0);
                let after = spacing.and_then(|value| value.after).unwrap_or(0.0);
                let mut gap_before = before;
                if suppress_contextual_spacing
                    && let (LayoutBlock::Paragraph(current), BlockExtent::Paragraph(_)) =
                        (block, measure)
                {
                    if let Some(previous) = preceding {
                        let (suppress_after, suppress_before) =
                            contextual_spacing_suppression(previous, current);
                        if suppress_after {
                            previous_after = 0.0;
                        }
                        if suppress_before {
                            gap_before = 0.0;
                        }
                    }
                    previous_paragraph = Some(current);
                }
                content_height += previous_after.max(gap_before) + visual - before - after;
                previous_after = after;
            }
            if is_rotated(source_cell) {
                content_height = longest_line_width(&measured_cell.blocks);
                previous_after = 0.0;
            }
            let padding_height = source_cell
                .padding
                .as_ref()
                .map_or(DEFAULT_CELL_PADDING_Y, |padding| padding.top)
                + source_cell
                    .padding
                    .as_ref()
                    .map_or(DEFAULT_CELL_PADDING_Y, |padding| padding.bottom);
            measured_cell.height =
                (content_height + previous_after).max(float_bottom) + padding_height;
            if source_cell.row_span.unwrap_or(1.0) <= 1.0 {
                max_height = max_height.max(measured_cell.height);
                max_padding_height = max_padding_height.max(padding_height);
            }
            max_border_height = max_border_height.max(cell_border_height(source_cell));
        }
        exact[row_index] = source_row.is_exact_height();
        measured_row.height = match (source_row.height, source_row.height_rule.as_deref()) {
            (Some(height), Some("exact")) => height,
            (Some(height), _) => max_height.max(height + max_padding_height) + max_border_height,
            (None, _) => max_height + max_border_height,
        };
    }

    let mut spanning_cells = Vec::new();
    for row_index in 0..rows.len() {
        for cell_index in 0..table.rows[row_index].cells.len() {
            let source_cell = &table.rows[row_index].cells[cell_index];
            let row_span = source_cell.row_span.unwrap_or(1.0).max(1.0) as usize;
            if row_span <= 1 {
                continue;
            }
            let last = (row_index + row_span - 1).min(rows.len() - 1);
            let needed = rows[row_index].cells[cell_index].height + cell_border_height(source_cell);
            spanning_cells.push((row_index, last, needed));
        }
    }
    spanning_cells.sort_unstable_by_key(|&(row_index, last, _)| (last, row_index));
    for (row_index, last, needed) in spanning_cells {
        let spanned = rows[row_index..=last]
            .iter()
            .map(|row| row.height)
            .sum::<f64>();
        let deficit = needed - spanned;
        if deficit <= 0.0 {
            continue;
        }
        let mut target = last;
        while target > row_index && exact[target] {
            target -= 1;
        }
        if !exact[target] {
            rows[target].height += deficit;
        }
    }

    for row_index in 0..rows.len() {
        if !remeasures || table.rows[row_index].height.is_none() {
            continue;
        }
        for cell_index in 0..table.rows[row_index].cells.len() {
            let cell = &mut table.rows[row_index].cells[cell_index];
            let row_span = cell.row_span.unwrap_or(1.0).max(1.0) as usize;
            if !is_rotated(cell) || row_span <= 1 {
                continue;
            }
            let last = (row_index + row_span - 1).min(rows.len() - 1);
            let spanned = rows[row_index..=last]
                .iter()
                .map(|row| row.height)
                .sum::<f64>();
            let padding = cell
                .padding
                .as_ref()
                .map_or(0.0, |padding| padding.top + padding.bottom);
            let length = (spanned - padding).max(1.0);
            let measured = &mut rows[row_index].cells[cell_index];
            measured.blocks = measurement.measure_cell(&mut cell.blocks, length)?;
            measured.height = longest_line_width(&measured.blocks) + padding;
            let deficit = measured.height + cell_border_height(cell) - spanned;
            let mut target = last;
            while target > row_index && exact[target] {
                target -= 1;
            }
            if deficit > 0.0 && !exact[target] {
                rows[target].height += deficit;
            }
        }
    }

    let outer_width = |border: &crate::docx_layout::types::CellBorderSpec| {
        if matches!(border.style.as_deref(), Some("none" | "nil")) {
            0.0
        } else {
            border.width.unwrap_or(0.0)
        }
    };
    let mut top_border = 0.0_f64;
    let mut bottom_border = 0.0_f64;
    for cell in &grid {
        let Some(borders) = &table.rows[cell.row_index].cells[cell.cell_index].borders else {
            continue;
        };
        if cell.row_index == 0 {
            top_border = top_border.max(borders.top.as_ref().map_or(0.0, outer_width));
        }
        if cell.row_index + cell.row_span >= rows.len() {
            bottom_border = bottom_border.max(borders.bottom.as_ref().map_or(0.0, outer_width));
        }
    }
    if let Some(row) = rows.first_mut().filter(|_| !exact[0]) {
        row.height += top_border / 2.0;
    }
    if let Some(row) = rows.last_mut() {
        row.height += if exact[exact.len() - 1] {
            bottom_border
        } else {
            bottom_border / 2.0
        };
    }

    let total_height = rows.iter().map(|row| row.height).sum();
    Ok(TableExtent {
        rows,
        column_widths,
        total_width: if resolved_total != 0.0 {
            resolved_total
        } else {
            explicit_width.unwrap_or(content_width)
        },
        total_height,
    })
}

fn longest_line_width(blocks: &[BlockExtent]) -> f64 {
    blocks
        .iter()
        .filter_map(|measure| match measure {
            BlockExtent::Paragraph(paragraph) => Some(
                paragraph
                    .lines
                    .iter()
                    .map(|line| line.width)
                    .fold(0.0, f64::max),
            ),
            _ => None,
        })
        .fold(0.0, f64::max)
}

fn is_rotated(cell: &crate::docx_layout::types::TableCell) -> bool {
    matches!(cell.text_direction.as_deref(), Some("btLr" | "tbRl"))
}

fn cell_paragraph_covers_placement(
    paragraph: &ParagraphBlock,
    extent: &ParagraphExtent,
    measured_height: f64,
) -> bool {
    let attrs = paragraph.attrs.as_ref();
    if extent.total_height == 0.0
        && attrs.is_some_and(|attrs| attrs.suppress_empty_paragraph_height == Some(true))
    {
        return false;
    }
    let spacing = attrs.and_then(|attrs| attrs.spacing.as_ref());
    let spacing_height = spacing.and_then(|value| value.before).unwrap_or(0.0)
        + spacing.and_then(|value| value.after).unwrap_or(0.0);
    let placed_height: f64 = extent
        .lines
        .iter()
        .map(|line| line.line_height + line.float_skip_before.unwrap_or(0.0))
        .sum();
    measured_height + 1e-4 >= spacing_height + placed_height
}

fn table_cell_block_height(block: &LayoutBlock, measure: &BlockExtent) -> f64 {
    let (LayoutBlock::Paragraph(paragraph), BlockExtent::Paragraph(extent)) = (block, measure)
    else {
        return extent_height(measure);
    };
    let attrs = paragraph.attrs.as_ref();
    if attrs.is_some_and(|attrs| attrs.leading_inline_box.is_some()) {
        return extent.total_height;
    }
    let [line] = extent.lines.as_slice() else {
        return extent.total_height;
    };
    let non_empty: Vec<_> = paragraph
        .runs
        .iter()
        .filter(|run| !matches!(run, Run::Text(text) if text.text.is_empty()))
        .collect();
    let image_only = !non_empty.is_empty()
        && non_empty.iter().all(|run| match run {
            Run::Image(image) => image.inline_math.is_none(),
            Run::Reserved(_) => true,
            _ => false,
        });
    if !image_only {
        return extent.total_height;
    }
    let image_height = non_empty
        .iter()
        .filter_map(|run| match run {
            Run::Image(image) => {
                Some(rotation_bound(&image.rotation_bounds, "height").unwrap_or(image.height))
            }
            Run::Reserved(reserved) => Some(reserved.height),
            _ => None,
        })
        .fold(0.0_f64, f64::max);
    let spacing = attrs.and_then(|attrs| attrs.spacing.as_ref());
    let rule = synthetic_line_rule(spacing);
    let grid_active = attrs.is_some_and(|attrs| {
        attrs.snap_to_grid != Some(false)
            && attrs
                .doc_grid_pitch_px
                .is_some_and(|pitch| pitch > 0.0 && pitch <= 100_000.0)
    }) && matches!(rule, None | Some(LineSpacingRule::Auto { .. }));
    let content_height = if grid_active && line.synthetic_fallback != Some(true) {
        line.line_height.max(image_height) + line.float_skip_before.unwrap_or(0.0)
    } else if matches!(rule, Some(LineSpacingRule::Auto { line_240ths }) if line_240ths > 240) {
        image_height + (line.line_height - line.ascent - line.descent).max(0.0)
    } else {
        image_height
    };
    spacing.and_then(|value| value.before).unwrap_or(0.0)
        + content_height
        + spacing.and_then(|value| value.after).unwrap_or(0.0)
}

pub fn extent_height(measure: &BlockExtent) -> f64 {
    match measure {
        BlockExtent::Paragraph(value) => value.total_height,
        BlockExtent::Table(value) => value.total_height,
        BlockExtent::Image(value) => value.height,
        BlockExtent::Shape(value) => value.height,
        BlockExtent::Chart(value) => value.height,
        BlockExtent::TextBox(value) => value.height,
        _ => 0.0,
    }
}

fn cell_border_height(cell: &crate::docx_layout::types::TableCell) -> f64 {
    cell.borders.as_ref().map_or(0.0, |borders| {
        borders
            .top
            .as_ref()
            .and_then(|border| border.width)
            .unwrap_or(0.0)
            + borders
                .bottom
                .as_ref()
                .and_then(|border| border.width)
                .unwrap_or(0.0)
    }) / 2.0
}

