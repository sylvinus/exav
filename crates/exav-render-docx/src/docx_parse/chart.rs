// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! DOCX packaging around the shared DrawingML chart part.

use indexmap::IndexMap;
use exav_render_ooxml::ooxml_drawingml::chart::{ChartXml, parse_chart_space};
use exav_render_ooxml::ooxml_drawingml::resolve_color_value_to_hex;
use serde::{Deserialize, Serialize};

use crate::docx_parse::drawingml::parse_color_element;
use crate::docx_parse::image::{
    ImagePosition, ImageSize, ImageWrap, PositionAxis, parse_position_h, parse_position_v,
    parse_wrap_element_without_distances,
};
use crate::docx_parse::relationships::{
    RelationshipMap, TargetMode, relationship_types, resolve_relative_path,
};
use crate::docx_parse::xml::{ParseBudget, ParseError, ParseLimits, XmlElement, parse_xml};

pub use exav_render_ooxml::ooxml_drawingml::chart::{
    ChartAxes, ChartAxis, ChartLegend, ChartMarker, ChartPlotGroup, ChartPoint, ChartSeries,
};

const MAX_DEEP_DEPTH: usize = 64;

pub type ChartPartsMap = IndexMap<String, Chart>;

impl ChartXml for XmlElement {
    fn local_name(&self) -> &str {
        XmlElement::local_name(self)
    }

    fn attribute(&self, prefix: Option<&str>, name: &str) -> Option<&str> {
        XmlElement::attribute(self, prefix, name)
    }

    fn child_elements(&self) -> impl Iterator<Item = &Self> {
        XmlElement::child_elements(self)
    }

    fn descendant_text(&self) -> String {
        self.text_content()
    }

    fn solid_fill_hex(&self) -> Option<String> {
        resolve_color_value_to_hex(parse_color_element(Some(self)).as_ref())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Chart {
    #[serde(rename = "type")]
    pub content_type: String,
    pub chart_type: String,
    #[serde(rename = "rId", skip_serializing_if = "Option::is_none")]
    pub relationship_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legend: Option<ChartLegend>,
    pub series: Vec<ChartSeries>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub axes: Option<ChartAxes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<ImageSize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrap: Option<ImageWrap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<ImagePosition>,
    pub plot_groups: Vec<ChartPlotGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub axis_list: Option<Vec<ChartAxis>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decorative: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relative_height: Option<f64>,
    /// The `w:drawing` that places the chart, replayed verbatim on save.
    /// Absent on package-level entries, which no drawing owns.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drawing_xml: Option<String>,
}

pub fn parse_chart_xml(
    xml: &[u8],
    path: Option<&str>,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Option<Chart>, ParseError> {
    let document = parse_xml(xml, part, budget)?;
    let Some(chart_space) = document.root() else {
        return Ok(None);
    };
    let Some(space) = parse_chart_space(chart_space) else {
        return Ok(None);
    };
    Ok(Some(Chart {
        content_type: "chart".to_owned(),
        chart_type: space.chart_type,
        relationship_id: None,
        path: path.map(str::to_owned),
        title: space.title,
        legend: space.legend,
        series: space.series,
        axes: space.axes,
        size: None,
        wrap: None,
        position: None,
        plot_groups: space.plot_groups,
        axis_list: space.axis_list,
        description: None,
        decorative: None,
        relative_height: None,
        drawing_xml: None,
    }))
}

/// Every chart the package carries, keyed by its normalized path and by the
/// `word/`-relative alias a drawing may reference it under.
///
/// A chart part is a decorative leaf: nothing structural is read from it and
/// nothing structural is read after it. So each gets its own [`ParseBudget`] —
/// one cached series can neither starve the body nor starve the next chart on
/// depth, attributes or text — and a part `parse_xml` refuses is skipped,
/// leaving the document to open with that chart missing exactly as it opens
/// when the part is absent. `parse_xml` reports only `MalformedXml`,
/// `UnsafeXml` and `ResourceLimit`, each naming this part; a hostile package is
/// refused earlier, by `ooxml_opc::unzip_parts`. A path
/// [`normalize_chart_path`] rejects cannot name a chart part either, so it is
/// skipped the same way.
///
/// What bounds the whole is one shared allowance of `max_xml_events`: every
/// part draws its event budget from the same remainder, so all the charts
/// together cost no more reads than one part was allowed before. A part the
/// remainder cannot cover is declined like a malformed one. Nothing else is
/// shared, so per-part isolation still holds.
pub fn parse_chart_parts<S: AsRef<[u8]>>(
    all_xml: &IndexMap<String, S>,
    limits: &ParseLimits,
) -> ChartPartsMap {
    let mut charts = ChartPartsMap::new();
    let mut events = limits.max_xml_events;
    for (path, xml) in all_xml {
        let Some(normalized) = chart_part_path(path) else {
            continue;
        };
        let part_limits = ParseLimits {
            max_xml_events: events,
            ..limits.clone()
        };
        let mut budget = ParseBudget::new(&part_limits);
        let parsed = parse_chart_xml(xml.as_ref(), Some(&normalized), path, &mut budget);
        events -= budget.xml_events();
        let Ok(Some(chart)) = parsed else {
            continue;
        };
        charts.insert(normalized.clone(), chart.clone());
        charts.insert(
            normalized
                .strip_prefix("word/")
                .unwrap_or(&normalized)
                .to_owned(),
            chart,
        );
    }
    charts
}

fn chart_part_path(path: &str) -> Option<String> {
    let normalized = normalize_chart_path(path).ok()?;
    let lower = normalized.to_ascii_lowercase();
    (lower.starts_with("word/charts/") && lower.ends_with(".xml")).then_some(normalized)
}

pub fn normalize_chart_path(target: &str) -> Result<String, ParseError> {
    if target.is_empty() {
        return Ok(String::new());
    }
    let mut normalized = target.trim_start_matches('/').to_owned();
    if normalized.starts_with("../") {
        // Pinned quirk: this branch is not subsequently prefixed with `word/`.
        normalized = resolve_relative_path("word/document.xml", &normalized)?;
    } else if normalized.starts_with("charts/") {
        normalized = format!("word/{normalized}");
    } else if !normalized.starts_with("word/") {
        normalized = format!("word/{normalized}");
    }
    Ok(normalized)
}

/// What chart reading made of one `<w:drawing>`.
#[derive(Clone, Debug, PartialEq)]
pub enum DrawingChart {
    /// The drawing names no internal chart part.
    None,
    /// The drawing names a chart part this package has no chart for: the
    /// parser declined it, or it is missing. Anything else the drawing holds
    /// belongs to that chart, so it must not be read as a picture.
    Unread,
    /// The chart the drawing names.
    Chart(Box<Chart>),
}

pub fn parse_chart_from_drawing(
    drawing: &XmlElement,
    relationships: Option<&RelationshipMap>,
    charts: Option<&ChartPartsMap>,
) -> Result<DrawingChart, ParseError> {
    let (Some(relationships), Some(charts)) = (relationships, charts) else {
        return Ok(DrawingChart::None);
    };
    let Some(chart_ref) = first_deep(drawing, "chart", 0) else {
        return Ok(DrawingChart::None);
    };
    let Some(relationship_id) = chart_ref.attribute(Some("r"), "id") else {
        return Ok(DrawingChart::None);
    };
    let Some(relationship) = relationships.get(relationship_id) else {
        return Ok(DrawingChart::None);
    };
    if relationship.relationship_type != relationship_types::CHART
        || relationship.target_mode == Some(TargetMode::External)
    {
        return Ok(DrawingChart::None);
    }
    let path = normalize_chart_path(&relationship.target)?;
    let alias = path.strip_prefix("word/").unwrap_or(&path);
    let Some(source) = charts.get(&path).or_else(|| charts.get(alias)) else {
        return Ok(DrawingChart::Unread);
    };
    if !exav_render_ooxml::shim::guard::work(20_000) {
        return Ok(DrawingChart::Unread);
    }
    let mut chart = source.clone();
    apply_drawing_metadata(&mut chart, drawing);
    chart.relationship_id = Some(relationship_id.to_owned());
    chart.path = Some(path);
    chart.size = parse_drawing_extent(drawing).or(chart.size);
    chart.drawing_xml = Some(drawing.to_raw_inline_xml());
    Ok(DrawingChart::Chart(Box::new(chart)))
}

fn first_deep<'a>(root: &'a XmlElement, local: &str, depth: usize) -> Option<&'a XmlElement> {
    if depth > MAX_DEEP_DEPTH {
        return None;
    }
    if root.local_name() == local {
        return Some(root);
    }
    root.child_elements()
        .find_map(|child| first_deep(child, local, depth + 1))
}

fn parse_number(raw: Option<&str>) -> Option<f64> {
    let value = raw?.trim();
    if value.is_empty() {
        return None;
    }
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok().map(|value| value as f64)
    } else if let Some(binary) = value
        .strip_prefix("0b")
        .or_else(|| value.strip_prefix("0B"))
    {
        u64::from_str_radix(binary, 2)
            .ok()
            .map(|value| value as f64)
    } else if let Some(octal) = value
        .strip_prefix("0o")
        .or_else(|| value.strip_prefix("0O"))
    {
        u64::from_str_radix(octal, 8).ok().map(|value| value as f64)
    } else {
        value.parse::<f64>().ok()
    }?;
    parsed.is_finite().then_some(parsed)
}

fn parse_drawing_extent(drawing: &XmlElement) -> Option<ImageSize> {
    let container = drawing
        .child_elements()
        .find(|child| matches!(child.name.as_str(), "wp:inline" | "wp:anchor"))?;
    let extent = container.child_by_full_name("wp:extent")?;
    let width = extent.parse_numeric_attribute(None, "cx", 1.0)?;
    let height = extent.parse_numeric_attribute(None, "cy", 1.0)?;
    Some(ImageSize { width, height })
}

fn apply_drawing_metadata(chart: &mut Chart, drawing: &XmlElement) {
    let Some(container) = drawing
        .child_elements()
        .find(|child| matches!(child.name.as_str(), "wp:inline" | "wp:anchor"))
    else {
        return;
    };
    let doc_pr = container.child_by_full_name("wp:docPr");
    chart.description = doc_pr
        .and_then(|value| value.attribute(None, "descr"))
        .map(str::to_owned);
    chart.decorative = (doc_pr.and_then(|value| value.parse_boolean_attribute(None, "decorative"))
        == Some(true))
    .then_some(true);
    let hidden =
        doc_pr.and_then(|value| value.parse_boolean_attribute(None, "hidden")) == Some(true);
    if container.name == "wp:inline" {
        chart.wrap = Some(ImageWrap {
            wrap_type: "inline".to_owned(),
            wrap_text: None,
            dist_t: None,
            dist_b: None,
            dist_l: None,
            dist_r: None,
            polygon: None,
        });
        return;
    }
    let behind_doc = container.parse_boolean_attribute(None, "behindDoc") == Some(true);
    let wrap_element = container.child_elements().find(|child| {
        matches!(
            child.name.as_str(),
            "wp:wrapNone"
                | "wp:wrapSquare"
                | "wp:wrapTight"
                | "wp:wrapThrough"
                | "wp:wrapTopAndBottom"
        )
    });
    chart.wrap = Some(parse_wrap_element_without_distances(
        wrap_element,
        behind_doc,
    ));
    let relative_height = parse_number(container.attribute(None, "relativeHeight"));
    chart.relative_height = relative_height;
    chart.position = Some(ImagePosition {
        use_simple_pos: None,
        simple_pos: None,
        relative_height,
        behind_doc: behind_doc.then_some(true),
        hidden: hidden.then_some(true),
        locked: None,
        horizontal: parse_position_h(container.child_by_full_name("wp:positionH")).unwrap_or(
            PositionAxis {
                relative_to: "column".to_owned(),
                alignment: None,
                pos_offset: None,
                offset: None,
            },
        ),
        vertical: parse_position_v(container.child_by_full_name("wp:positionV")).unwrap_or(
            PositionAxis {
                relative_to: "paragraph".to_owned(),
                alignment: None,
                pos_offset: None,
                offset: None,
            },
        ),
    });
}

