// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::docx_layout::footnotes::NoteLayoutInput;
use crate::docx_layout::measure_blocks::MeasurementConfig;
use crate::docx_layout::types::{
    ColumnLayout, HeaderFooterRefs, Input, Layout, LayoutBlock, NoteAreaContract, PageMargins, Size,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentRegions {
    #[serde(default)]
    pub sections: Vec<RegionSection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers_footers: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note_areas: Option<Vec<NoteAreaContract>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<Value>,
    /// Each header part's own watermark, by relationship id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub header_watermarks: BTreeMap<String, Value>,
    #[serde(default)]
    pub note_settings: NoteSettings,
    #[serde(default)]
    pub even_and_odd_headers: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<AuthoredRegionSettings>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionSection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<Size>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margins: Option<PageMargins>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<ColumnLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_footer_refs: Option<HeaderFooterRefs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_numbering: Option<PageNumbering>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_distance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_distance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_borders: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vertical_align: Option<String>,
    #[serde(default)]
    pub note_settings: NoteSettings,
    #[serde(default)]
    pub title_pg: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub even_and_odd_headers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub properties: Option<AuthoredSectionProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_start: Option<crate::docx_layout::types::SectionBreakType>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoredRegionSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility_flags: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footnote_pr: Option<NoteProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endnote_pr: Option<NoteProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub even_and_odd_headers: Option<bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoredSectionProperties {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc_grid: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_width: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_height: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin_top: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin_right: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin_bottom: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub margin_left: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_distance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_distance: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gutter: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_count: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_space: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equal_width: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<AuthoredColumn>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::docx_layout::whole_number::footnote_columns"
    )]
    pub footnote_columns: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_start: Option<crate::docx_layout::types::SectionBreakType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vertical_align: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_references: Option<Vec<AuthoredHeaderFooterReference>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footer_references: Option<Vec<AuthoredHeaderFooterReference>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_pg: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub even_and_odd_headers: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_numbering: Option<PageNumbering>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_borders: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watermark: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footnote_pr: Option<NoteProperties>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endnote_pr: Option<NoteProperties>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthoredColumn {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthoredHeaderFooterReference {
    pub r#type: String,
    #[serde(rename = "rId")]
    pub r_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteSettings {
    #[serde(default)]
    pub footnote: NoteProperties,
    #[serde(default)]
    pub endnote: NoteProperties,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::docx_layout::whole_number::footnote_columns"
    )]
    pub footnote_columns: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoteProperties {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_fmt: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::docx_layout::whole_number::note_num_start"
    )]
    pub num_start: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_restart: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_number_format: Option<String>,
}

impl NoteProperties {
    pub fn overlay(&mut self, authored: &Self) {
        if authored.position.is_some() {
            self.position.clone_from(&authored.position);
        }
        if authored.num_fmt.is_some() {
            self.num_fmt.clone_from(&authored.num_fmt);
        }
        if authored.num_start.is_some() {
            self.num_start = authored.num_start;
        }
        if authored.num_restart.is_some() {
            self.num_restart.clone_from(&authored.num_restart);
        }
        if authored.custom_number_format.is_some() {
            self.custom_number_format
                .clone_from(&authored.custom_number_format);
        }
    }
}

impl DocumentRegions {
    pub fn normalize_authored(&mut self) {
        if let Some(settings) = &self.settings {
            if let Some(footnote) = &settings.footnote_pr {
                self.note_settings.footnote.overlay(footnote);
            }
            if let Some(endnote) = &settings.endnote_pr {
                self.note_settings.endnote.overlay(endnote);
            }
            if let Some(even_and_odd_headers) = settings.even_and_odd_headers {
                self.even_and_odd_headers = even_and_odd_headers;
            }
        }
        for section in &mut self.sections {
            section.normalize_authored();
        }
    }

    pub fn note_properties(&self, section_index: usize, kind: &str) -> NoteProperties {
        let mut properties = if kind == "endnote" {
            self.note_settings.endnote.clone()
        } else {
            self.note_settings.footnote.clone()
        };
        if let Some(section) = self
            .sections
            .get(section_index)
            .or_else(|| self.sections.last())
        {
            let authored = if kind == "endnote" {
                &section.note_settings.endnote
            } else {
                &section.note_settings.footnote
            };
            properties.overlay(authored);
        }
        properties
    }

    /// One paragraph-spacing line, in pixels.
    pub fn paragraph_spacing_line_px(&self, section_index: usize) -> f64 {
        self.sections
            .get(section_index)
            .or_else(|| self.sections.last())
            .and_then(|section| section.properties.as_ref())
            .and_then(|properties| properties.doc_grid.as_ref())
            .filter(|grid| {
                matches!(
                    grid.get("type").and_then(Value::as_str),
                    Some("lines" | "linesAndChars" | "snapToChars")
                )
            })
            .and_then(|grid| grid.get("linePitch").and_then(Value::as_f64))
            .filter(|pitch| pitch.is_finite() && *pitch > 0.0)
            .map_or(16.0, twips_to_pixels)
    }

    /// Document-grid snap pitch in pixels for line-height snapping
    /// (`w:docGrid`, §17.6.5), or `None` when the grid is inactive.
    ///
    /// Activation is narrow: only grid types `lines`, `linesAndChars` and
    /// `snapToChars` with a finite positive `linePitch` snap. `default` (or
    /// a bare `linePitch` with no type, as many English corpus documents
    /// carry) yields `None`, leaving those files completely unaffected.
    pub fn doc_grid_snap_pitch_px(&self, section_index: usize) -> Option<f64> {
        self.sections
            .get(section_index)
            .or_else(|| self.sections.last())
            .and_then(|section| section.properties.as_ref())
            .and_then(|properties| properties.doc_grid.as_ref())
            .filter(|grid| {
                matches!(
                    grid.get("type").and_then(Value::as_str),
                    Some("lines" | "linesAndChars" | "snapToChars")
                )
            })
            .and_then(|grid| grid.get("linePitch").and_then(Value::as_f64))
            .filter(|pitch| pitch.is_finite() && *pitch > 0.0)
            .map(twips_to_pixels)
    }

    pub fn footnote_columns(&self, section_index: usize) -> u64 {
        self.sections
            .get(section_index)
            .or_else(|| self.sections.last())
            .and_then(|section| section.note_settings.footnote_columns)
            .or(self.note_settings.footnote_columns)
            .unwrap_or(1)
            .max(1)
    }
}

impl RegionSection {
    pub fn page_number_start(&self) -> Option<u64> {
        let start = self.page_numbering.as_ref()?.start?;
        let odd = match self.section_start {
            Some(crate::docx_layout::types::SectionBreakType::OddPage) => true,
            Some(crate::docx_layout::types::SectionBreakType::EvenPage) => false,
            _ => return Some(start),
        };
        Some(if (start % 2 != 0) == odd {
            start
        } else {
            start.checked_add(1).unwrap_or_else(|| start - 1)
        })
    }

    fn normalize_authored(&mut self) {
        let Some(properties) = self.properties.as_ref() else {
            return;
        };
        let page_width = properties.page_width.filter(|value| *value != 0.0);
        let page_height = properties.page_height.filter(|value| *value != 0.0);
        self.page_size = Some(Size {
            w: page_width.map_or(816.0, twips_to_pixels),
            h: page_height.map_or(1056.0, twips_to_pixels),
        });
        let gutter = properties.gutter.map_or(0.0, twips_to_pixels);
        self.margins = Some(PageMargins {
            top: properties.margin_top.map_or(96.0, twips_to_pixels),
            right: properties.margin_right.map_or(96.0, twips_to_pixels),
            bottom: properties.margin_bottom.map_or(96.0, twips_to_pixels),
            left: properties.margin_left.map_or(96.0, twips_to_pixels) + gutter,
            header: Some(properties.header_distance.map_or(48.0, twips_to_pixels)),
            footer: Some(properties.footer_distance.map_or(48.0, twips_to_pixels)),
        });
        let count = properties.column_count.unwrap_or_else(|| {
            properties
                .columns
                .as_ref()
                .map_or(1.0, |columns| columns.len() as f64)
        });
        self.columns = (count > 1.0).then(|| ColumnLayout {
            count,
            gap: twips_to_pixels(properties.column_space.unwrap_or(720.0)),
            equal_width: Some(properties.equal_width.unwrap_or(true)),
            separator: properties.separator,
            columns: properties.columns.as_ref().map(|columns| {
                columns
                    .iter()
                    .take(count as usize)
                    .map(|column| crate::docx_layout::types::ColumnDefinition {
                        width: column.width.map(twips_to_pixels),
                        space: column.space.map(twips_to_pixels),
                    })
                    .collect()
            }),
        });
        self.header_distance = properties.header_distance.map(twips_to_pixels);
        self.footer_distance = properties.footer_distance.map(twips_to_pixels);
        self.page_borders.clone_from(&properties.page_borders);
        self.watermark.clone_from(&properties.watermark);
        self.vertical_align.clone_from(&properties.vertical_align);
        self.page_numbering.clone_from(&properties.page_numbering);
        self.title_pg = properties.title_pg.unwrap_or(false);
        self.even_and_odd_headers = properties.even_and_odd_headers;
        self.section_start = properties.section_start;
        self.note_settings.footnote_columns = properties.footnote_columns;
        if let Some(footnote) = &properties.footnote_pr {
            self.note_settings.footnote.overlay(footnote);
        }
        if let Some(endnote) = &properties.endnote_pr {
            self.note_settings.endnote.overlay(endnote);
        }
        self.header_footer_refs = authored_header_footer_refs(properties);
    }
}

fn authored_header_footer_refs(properties: &AuthoredSectionProperties) -> Option<HeaderFooterRefs> {
    let mut refs = HeaderFooterRefs {
        header_default: None,
        header_first: None,
        header_even: None,
        footer_default: None,
        footer_first: None,
        footer_even: None,
    };
    for reference in properties.header_references.iter().flatten() {
        match reference.r#type.as_str() {
            "default" => refs.header_default = Some(reference.r_id.clone()),
            "first" => refs.header_first = Some(reference.r_id.clone()),
            "even" => refs.header_even = Some(reference.r_id.clone()),
            _ => {}
        }
    }
    for reference in properties.footer_references.iter().flatten() {
        match reference.r#type.as_str() {
            "default" => refs.footer_default = Some(reference.r_id.clone()),
            "first" => refs.footer_first = Some(reference.r_id.clone()),
            "even" => refs.footer_even = Some(reference.r_id.clone()),
            _ => {}
        }
    }
    (refs.header_default.is_some()
        || refs.header_first.is_some()
        || refs.header_even.is_some()
        || refs.footer_default.is_some()
        || refs.footer_first.is_some()
        || refs.footer_even.is_some())
    .then_some(refs)
}

fn twips_to_pixels(twips: f64) -> f64 {
    twips / 15.0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PageNumbering {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::docx_layout::whole_number::page_start"
    )]
    pub start: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegionLayoutInput {
    #[serde(default)]
    pub cached_page_totals: bool,
    #[serde(default)]
    pub measured: Vec<crate::docx_layout::types::MeasuredBlock>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_story: Option<String>,
    #[serde(default)]
    pub options: crate::docx_layout::types::LayoutOptions,
    #[serde(default)]
    pub regions: DocumentRegions,
    #[serde(default)]
    pub notes: NoteLayoutInput,
    #[serde(default)]
    pub measurement: MeasurementConfig,
    #[serde(default)]
    pub render_env: Value,
}

impl RegionLayoutInput {
    pub fn split(
        mut self,
    ) -> (
        Input,
        DocumentRegions,
        NoteLayoutInput,
        MeasurementConfig,
        Value,
        Option<String>,
    ) {
        self.regions.normalize_authored();
        let mode = self
            .regions
            .settings
            .as_ref()
            .and_then(|settings| settings.compatibility_flags.as_ref())
            .and_then(|compat| compat.get("compatibilityMode"))
            .or_else(|| self.measurement.compat.get("compatibilityMode"))
            .cloned()
            .unwrap_or(serde_json::json!(12));
        if !self.measurement.compat.is_object() {
            self.measurement.compat = serde_json::json!({});
        }
        self.measurement.compat["compatibilityMode"] = mode;
        if let Some(compatibility) = self
            .regions
            .settings
            .as_ref()
            .and_then(|settings| settings.compatibility_flags.as_ref())
            && let Some(env) = self.render_env.as_object_mut()
        {
            env.entry("compatibilityFlags")
                .or_insert_with(|| compatibility.clone());
        }
        (
            Input {
                measured: self.measured,
                options: self.options,
            },
            self.regions,
            self.notes,
            self.measurement,
            self.render_env,
            self.body_story,
        )
    }
}

pub fn apply_section_geometry(input: &mut Input, regions: &DocumentRegions) {
    apply_section_geometry_to_blocks(&mut input.measured, &mut input.options, regions);
}

/// Maps physical sections to caller entries only when block SDTs add sections.
pub fn section_region_indices<'a>(
    blocks: impl IntoIterator<Item = &'a LayoutBlock>,
) -> Option<Vec<usize>> {
    let mut indices: Option<Vec<usize>> = None;
    let mut region_index = 0;
    for block in blocks {
        let LayoutBlock::SectionBreak(section_break) = block else {
            continue;
        };
        if let Some(indices) = &mut indices {
            indices.push(region_index);
        }
        if section_break.is_self_describing() {
            indices.get_or_insert_with(|| (0..=region_index).collect());
        } else {
            region_index += 1;
        }
    }
    if let Some(indices) = &mut indices {
        indices.push(region_index);
    }
    indices
}

/// Whether a block closes an entry supplied by the caller.
pub fn advances_region_section(block: &LayoutBlock) -> bool {
    matches!(block, LayoutBlock::SectionBreak(section) if !section.is_self_describing())
}

pub fn apply_section_geometry_to_blocks<T>(
    blocks: &mut [T],
    options: &mut crate::docx_layout::types::LayoutOptions,
    regions: &DocumentRegions,
) where
    T: RegionBlock,
{
    let Some(first) = regions.sections.first() else {
        return;
    };
    let restarts: Vec<_> = regions
        .sections
        .iter()
        .map(|section| {
            Some(crate::docx_layout::types::SectionPageRestart {
                start: section.page_number_start()?,
                align_parity: section
                    .even_and_odd_headers
                    .unwrap_or(regions.even_and_odd_headers),
            })
        })
        .collect();
    options.section_page_restarts = restarts.iter().any(Option::is_some).then_some(restarts);
    if first.page_size.is_some() {
        options.page_size.clone_from(&first.page_size);
    }
    if first.margins.is_some() {
        options.margins.clone_from(&first.margins);
    }
    if first.columns.is_some() {
        options.columns.clone_from(&first.columns);
    }
    if let Some(last) = regions.sections.last() {
        if last.page_size.is_some() {
            options.final_page_size.clone_from(&last.page_size);
        }
        if last.margins.is_some() {
            options.final_margins.clone_from(&last.margins);
        }
        options.columns.clone_from(&last.columns);
        options.body_break_type = last.section_start;
    }
    let mut section_index = 0;
    let mut first_break = true;
    for item in blocks {
        let LayoutBlock::SectionBreak(section_break) = item.block_mut() else {
            continue;
        };
        let ends_first_section = first_break;
        first_break = false;
        if section_break.is_self_describing() {
            if ends_first_section {
                if section_break.page_size.is_some() {
                    options.page_size.clone_from(&section_break.page_size);
                }
                if section_break.margins.is_some() {
                    options.margins.clone_from(&section_break.margins);
                }
            }
            continue;
        }
        let Some(section) = regions.sections.get(section_index) else {
            break;
        };
        if section.page_size.is_some() {
            section_break.page_size.clone_from(&section.page_size);
        }
        if section.margins.is_some() {
            section_break.margins.clone_from(&section.margins);
        }
        if section.columns.is_some() {
            section_break.columns.clone_from(&section.columns);
        }
        section_index += 1;
    }
}

pub trait RegionBlock {
    fn block_mut(&mut self) -> &mut LayoutBlock;
}

impl RegionBlock for crate::docx_layout::types::MeasuredBlock {
    fn block_mut(&mut self) -> &mut LayoutBlock {
        &mut self.block
    }
}

impl RegionBlock for LayoutBlock {
    fn block_mut(&mut self) -> &mut LayoutBlock {
        self
    }
}

/// Stamps each page with its section's regions and numbering. A section's page numbers restart at
/// its `w:pgNumType w:start` and otherwise continue from the previous page, whatever the format;
/// a page whose number is not its physical one always carries a label.
pub fn apply_document_regions(layout: &mut Layout, regions: &DocumentRegions) {
    apply_document_regions_with(layout, regions, |_| {});
}

/// Stamps page regions and appends indices whose section or numbering changed.
pub fn apply_document_regions_tracked(
    layout: &mut Layout,
    regions: &DocumentRegions,
    changed: &mut Vec<usize>,
) {
    apply_document_regions_with(layout, regions, |index| changed.push(index));
}

/// Stamps page regions and reports changed section and numbering stamps.
fn apply_document_regions_with(
    layout: &mut Layout,
    regions: &DocumentRegions,
    mut changed: impl FnMut(usize),
) {
    let mut page_counts = BTreeMap::<usize, u64>::new();
    let mut previous_number = 0_u64;
    for (page_index, page) in layout.pages.iter_mut().enumerate() {
        let section_id = std::mem::take(&mut page.section_id);
        let section_index_before = page.section_index;
        let section_page_index_before = page.section_page_index;
        let section_page_number = page.section_page_number;
        let page_label = std::mem::take(&mut page.page_label);
        let section_index = page.region_section_index;
        page.section_index = Some(section_index as u64);
        let section = regions
            .sections
            .get(section_index)
            .or_else(|| regions.sections.last());
        let section_page_index = page_counts.entry(section_index).or_default();
        page.section_page_index = Some(*section_page_index);
        page.section_page_number = None;
        page.page_label = None;
        page.page_numbering = None;
        *section_page_index += 1;

        if let Some(section) = section {
            page.section_id = section
                .section_id
                .clone()
                .or_else(|| Some(section_index.to_string()));
            let _ = exav_render_ooxml::shim::guard::work(section_index as u64);
            page.header_footer_refs = effective_header_footer_refs(regions, section_index);
            page.header_distance = section.header_distance;
            page.footer_distance = section.footer_distance;
            page.page_borders = section.page_borders.clone();
            page.watermark = section
                .watermark
                .clone()
                .or_else(|| regions.watermark.clone());
            page.vertical_align = section.vertical_align.clone();
            let restart = section
                .page_number_start()
                .filter(|_| page.section_page_index == Some(0));
            let number = restart.unwrap_or(previous_number.saturating_add(1));
            if let Some(numbering) = &section.page_numbering {
                page.section_page_number = Some(number);
                page.page_label = Some(format_number(
                    number as i64,
                    numbering.format.as_deref().unwrap_or("decimal"),
                ));
                page.page_numbering = serde_json::to_string(&numbering)
                    .ok()
                    .and_then(|s| serde_json::from_str(&s).ok());
            } else if number != u64::from(page.number) {
                page.section_page_number = Some(number);
                page.page_label = Some(number.to_string());
            }
            previous_number = number;
        } else {
            page.section_id = Some(section_index.to_string());
            page.watermark = regions.watermark.clone();
            previous_number = previous_number.saturating_add(1);
        }

        if let Some(areas) = &regions.note_areas {
            let selected: Vec<_> = areas
                .iter()
                .filter(|area| area.page_index == Some(page_index as u64))
                .cloned()
                .collect();
            if !selected.is_empty() {
                page.note_areas = Some(selected);
            }
        }
        if section_id.as_deref() != page.section_id.as_deref()
            || section_index_before != page.section_index
            || section_page_index_before != page.section_page_index
            || section_page_number != page.section_page_number
            || page_label.as_deref() != page.page_label.as_deref()
        {
            changed(page_index);
        }
    }
}

pub fn effective_header_footer_refs(
    regions: &DocumentRegions,
    section_index: usize,
) -> Option<HeaderFooterRefs> {
    let mut effective = HeaderFooterRefs::default();
    for section in regions.sections.iter().take(section_index + 1) {
        if let Some(authored) = &section.header_footer_refs {
            effective.inherit(authored);
        }
    }
    (effective != HeaderFooterRefs::default()).then_some(effective)
}

/// Resolved PAGE field text for one page.
pub(crate) fn page_field_text(page_label: Option<&str>, page_number: u64) -> Cow<'_, str> {
    match page_label {
        Some(label) => Cow::Borrowed(label),
        None => Cow::Owned(page_number.to_string()),
    }
}

pub(crate) fn format_number(number: i64, format: &str) -> String {
    match format {
        "decimalZero" => format!("{number:02}"),
        "decimalZero3" => format!("{number:03}"),
        "decimalZero4" => format!("{number:04}"),
        "decimalZero5" => format!("{number:05}"),
        "upperRoman" => roman(number).to_uppercase(),
        "lowerRoman" => roman(number),
        "upperLetter" => letters(number).to_uppercase(),
        "lowerLetter" => letters(number),
        "ordinal" => ordinal(number),
        "bullet" => "•".to_owned(),
        "none" => String::new(),
        "decimalEnclosedParen" => format!("({number})"),
        "numberInDash" => format!("-{number}-"),
        _ => number.to_string(),
    }
}

fn roman(number: i64) -> String {
    if !(1..=3999).contains(&number) {
        return number.to_string();
    }
    let mut remaining = number;
    let mut output = String::new();
    for (value, numeral) in [
        (1000, "m"),
        (900, "cm"),
        (500, "d"),
        (400, "cd"),
        (100, "c"),
        (90, "xc"),
        (50, "l"),
        (40, "xl"),
        (10, "x"),
        (9, "ix"),
        (5, "v"),
        (4, "iv"),
        (1, "i"),
    ] {
        while remaining >= value {
            output.push_str(numeral);
            remaining -= value;
        }
    }
    output
}

fn letters(mut number: i64) -> String {
    if number == 0 {
        return String::new();
    }
    let mut output = Vec::new();
    while number > 0 {
        output.push((b'a' + ((number - 1) % 26) as u8) as char);
        number = (number - 1) / 26;
    }
    output.into_iter().rev().collect()
}

fn ordinal(number: i64) -> String {
    let suffix = if (11..=13).contains(&(number % 100)) {
        "th"
    } else {
        match number % 10 {
            1 => "st",
            2 => "nd",
            3 => "rd",
            _ => "th",
        }
    };
    format!("{number}{suffix}")
}

