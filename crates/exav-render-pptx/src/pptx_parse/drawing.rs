// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, HashMap, HashSet};

use exav_render_ooxml::ooxml_drawingml::{
    ColorValue, GradientFill, GradientStop, LineEnd, OuterShadow, PatternFill, ShapeEffects,
    ShapeFill, ShapeOutline, ShapeStyle, StyleReference,
};

use crate::pptx_parse::PptxError;
use crate::pptx_parse::custom_geometry::parse_custom_geometry;
use crate::pptx_parse::fmath;
use crate::pptx_parse::model::*;
use crate::pptx_parse::relationships::Relationship;
use crate::pptx_parse::theme::system_color_value;
use crate::pptx_parse::xml::{ParseBudget, XmlElement, XmlNode, alternate_content_branch};

pub(crate) const MAX_SAFE_EMU: i64 = 1_000_000_000_000_000;
const ANGLE_UNITS_PER_DEGREE: f64 = 60_000.0;
const ADJUSTMENT_SCALE: f64 = 100_000.0;
/// `ST_TextPoint` bound: hundredths of a point, +/- 4000pt.
const MAX_TEXT_SPACING_HUNDREDTHS: i32 = 400_000;
/// Most `a:tab` stops one paragraph keeps.
const MAX_TAB_STOPS: usize = 64;

#[derive(Clone, Copy)]
pub(crate) struct GuideValue {
    pub(crate) value: f64,
    pub(crate) extent_power: f64,
}

impl GuideValue {
    fn scalar(value: f64) -> Self {
        Self {
            value,
            extent_power: 0.0,
        }
    }

    fn extent(value: f64) -> Self {
        Self {
            value,
            extent_power: 1.0,
        }
    }
}

pub(crate) struct CommonSlideData {
    pub name: Option<String>,
    pub background: Option<ShapeFill>,
    pub background_picture: Option<Box<PictureFill>>,
    pub background_reference: Option<StyleReference>,
    pub shapes: Vec<ShapeNode>,
}

pub(crate) fn common_slide_data(
    root: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
) -> Result<CommonSlideData, PptxError> {
    common_slide_data_with_vml(
        root,
        relationships,
        part,
        budget,
        elements,
        &BTreeMap::new(),
    )
}

pub(crate) fn common_slide_data_with_vml(
    root: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
    previews: &BTreeMap<String, PictureFill>,
) -> Result<CommonSlideData, PptxError> {
    let common = root.child("cSld");
    let name = common
        .and_then(|value| value.attribute("name"))
        .map(str::to_owned);
    let background_element = common.and_then(|value| value.child("bg"));
    let background = background_element.and_then(parse_background);
    let background_picture = background_element
        .and_then(|value| value.child("bgPr"))
        .and_then(|value| parse_picture_fill(value, relationships))
        .map(Box::new);
    let background_reference = background_element
        .and_then(|value| value.child("bgRef"))
        .map(|reference| StyleReference {
            index: reference
                .attribute("idx")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default(),
            color: parse_color_container(reference),
        });
    let mut shapes = if let Some(tree) = common.and_then(|value| value.child("spTree")) {
        parse_shape_children(tree, relationships, part, budget, elements, previews, true)?
    } else {
        Vec::new()
    };
    resolve_group_fill(&mut shapes, None);
    Ok(CommonSlideData {
        name,
        background,
        background_picture,
        background_reference,
        shapes,
    })
}

pub(crate) fn custom_prompt_shape_ids(root: &XmlElement) -> Vec<u32> {
    fn collect(parent: &XmlElement, ids: &mut Vec<u32>) {
        for child in parent.child_elements() {
            match child.local_name() {
                "sp" => {
                    let Some(non_visual) = child.child("nvSpPr") else {
                        continue;
                    };
                    let custom = non_visual
                        .child("nvPr")
                        .and_then(|value| value.child("ph"))
                        .and_then(|value| value.attribute("hasCustomPrompt"))
                        .is_some_and(parse_bool);
                    if custom
                        && let Some(id) = non_visual
                            .child("cNvPr")
                            .and_then(|value| value.attribute("id"))
                            .and_then(|value| value.parse().ok())
                    {
                        ids.push(id);
                    }
                }
                "grpSp" => collect(child, ids),
                "AlternateContent" => {
                    if let Some(branch) = alternate_content_branch(child) {
                        collect(branch, ids);
                    }
                }
                _ => {}
            }
        }
    }

    let mut ids = Vec::new();
    if let Some(tree) = root.child("cSld").and_then(|common| common.child("spTree")) {
        collect(tree, &mut ids);
        ids.sort_unstable();
        ids.dedup();
    }
    ids
}

pub(crate) fn parse_text_styles(root: &XmlElement) -> TextStyleSet {
    let Some(styles) = root.child("txStyles") else {
        return TextStyleSet::default();
    };
    TextStyleSet {
        title: parse_style_levels(styles.child("titleStyle")),
        body: parse_style_levels(styles.child("bodyStyle")),
        other: parse_style_levels(styles.child("otherStyle")),
    }
}

pub(crate) fn parse_style_levels(element: Option<&XmlElement>) -> Vec<ParagraphProperties> {
    let Some(element) = element else {
        return Vec::new();
    };
    if element.child_elements().into_iter().next().is_none()
        || !exav_render_ooxml::shim::guard::memory(
            9 * std::mem::size_of::<ParagraphProperties>() as u64,
        )
    {
        return Vec::new();
    }
    let mut levels = vec![ParagraphProperties::default(); 9];
    let mut found = false;
    for child in element.child_elements() {
        let name = child.local_name();
        let Some(level) = name
            .strip_prefix("lvl")
            .and_then(|value| value.strip_suffix("pPr"))
            .and_then(|value| value.parse::<usize>().ok())
        else {
            continue;
        };
        if (1..=9).contains(&level) {
            levels[level - 1] = parse_paragraph_properties(Some(child));
            found = true;
        }
    }
    if found { levels } else { Vec::new() }
}

/// The shapes of a `ppt/diagrams/drawing#.xml`. Its `dsp:spTree` carries the
/// same elements a slide's does, in the same coordinates as the graphic frame
/// that names it, so it parses and draws like a group.
pub(crate) fn parse_diagram_drawing(
    root: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
) -> Result<Vec<ShapeNode>, PptxError> {
    let Some(tree) = root.descendants_named("spTree").first().copied() else {
        return Ok(Vec::new());
    };
    parse_shape_children(
        tree,
        relationships,
        part,
        budget,
        elements,
        &BTreeMap::new(),
        false,
    )
}

const MAX_DIAGRAM_DEPTH: usize = 32;
const MAX_DIAGRAM_SHAPES: usize = 4_096;
pub(crate) const DIAGRAM_EXTENT_EMU: i64 = 914_400;

#[derive(Clone, Copy)]
pub(crate) enum BasicLayout {
    List,
    Process,
    Hierarchy,
}

struct DiagramBox {
    paragraphs: Vec<(u32, String)>,
}

struct RawDiagramPoint {
    id: String,
    is_doc: bool,
    paragraphs: Vec<String>,
}

struct DiagramTreeNode {
    paragraphs: Vec<String>,
    children: Vec<DiagramTreeNode>,
}

pub(crate) fn layout_basic_diagram(
    data_root: &XmlElement,
    kind: BasicLayout,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Vec<ShapeNode>, PptxError> {
    let nodes = parse_data_model_points(data_root);
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let boxes = build_diagram_boxes(&nodes, kind);
    if boxes.is_empty() {
        return Ok(Vec::new());
    }
    let width = DIAGRAM_EXTENT_EMU as f64;
    let height = DIAGRAM_EXTENT_EMU as f64;
    match kind {
        BasicLayout::Hierarchy => layout_hierarchy(&boxes, width, height, part, budget),
        BasicLayout::List | BasicLayout::Process => {
            layout_linear(&boxes, width, height, kind, part, budget)
        }
    }
}

pub(crate) fn classify_layout(root: &XmlElement) -> BasicLayout {
    if layout_contains(
        root,
        &[
            "cycle", "matrix", "pyramid", "radial", "venn", "target", "gear",
        ],
    ) {
        return BasicLayout::List;
    }
    if layout_contains(
        root,
        &["hierarchy", "organization chart", "org chart", "orgchart"],
    ) {
        return BasicLayout::Hierarchy;
    }
    if layout_contains(root, &["chevron", "process"]) {
        return BasicLayout::Process;
    }
    BasicLayout::List
}

fn layout_contains(root: &XmlElement, needles: &[&str]) -> bool {
    let contains = |value: &str| {
        needles.iter().any(|needle| {
            value
                .as_bytes()
                .windows(needle.len())
                .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
        })
    };
    root.attributes.values().any(|value| contains(value))
        || root.children.iter().any(|child| match child {
            XmlNode::Element(child) => layout_contains(child, needles),
            XmlNode::Text(text) => contains(text),
        })
}

fn parse_data_model_points(root: &XmlElement) -> Vec<DiagramTreeNode> {
    let mut points = Vec::new();
    let mut connections: HashMap<String, Vec<(u32, usize, String)>> = HashMap::new();
    let mut connection_order = 0;
    collect_diagram_data(
        root,
        &mut points,
        &mut connections,
        &mut connection_order,
        0,
    );
    for list in connections.values_mut() {
        list.sort_by_key(|(ord, index, _)| (*ord, *index));
    }
    let mut by_id = HashMap::with_capacity(points.len());
    for point in &points {
        by_id.entry(point.id.as_str()).or_insert(point);
    }
    let mut has_non_doc_parent = HashSet::new();
    for (src, children) in &connections {
        let from_doc = by_id.get(src.as_str()).is_some_and(|point| point.is_doc);
        if !from_doc && by_id.contains_key(src.as_str()) {
            for (_, _, dest) in children {
                has_non_doc_parent.insert(dest.as_str());
            }
        }
    }
    let mut visited = HashSet::new();
    let mut roots = Vec::new();
    for point in points.iter().filter(|point| point.is_doc) {
        roots.extend(build_point_subtree(
            &point.id,
            &by_id,
            &connections,
            &mut visited,
            0,
        ));
    }
    for point in &points {
        if !point.is_doc
            && !point.paragraphs.is_empty()
            && !has_non_doc_parent.contains(point.id.as_str())
            && !visited.contains(point.id.as_str())
        {
            roots.extend(build_point_subtree(
                &point.id,
                &by_id,
                &connections,
                &mut visited,
                0,
            ));
        }
    }
    for point in &points {
        if !point.is_doc && !point.paragraphs.is_empty() && !visited.contains(point.id.as_str()) {
            roots.extend(build_point_subtree(
                &point.id,
                &by_id,
                &connections,
                &mut visited,
                0,
            ));
        }
    }
    roots
}

fn collect_diagram_data(
    element: &XmlElement,
    points: &mut Vec<RawDiagramPoint>,
    connections: &mut HashMap<String, Vec<(u32, usize, String)>>,
    connection_order: &mut usize,
    depth: usize,
) {
    if depth > MAX_DIAGRAM_DEPTH {
        return;
    }
    match element.local_name() {
        "pt" if points.len() < MAX_DIAGRAM_SHAPES => {
            let point_type = element.attribute("type");
            let is_doc = point_type == Some("doc");
            let paragraphs = if matches!(point_type, Some("doc" | "pres" | "parTrans" | "sibTrans"))
            {
                Vec::new()
            } else {
                collect_point_paragraphs(element)
            };
            if is_doc || !paragraphs.is_empty() || element.attribute("modelId").is_some() {
                let id = element
                    .attribute("modelId")
                    .map(str::to_owned)
                    .unwrap_or_else(|| points.len().to_string());
                points.push(RawDiagramPoint {
                    id,
                    is_doc,
                    paragraphs,
                });
            }
        }
        "cxn" if matches!(element.attribute("type"), None | Some("parOf")) => {
            if let (Some(src), Some(dest)) =
                (element.attribute("srcId"), element.attribute("destId"))
                && *connection_order < MAX_DIAGRAM_SHAPES
            {
                let ord = element
                    .attribute("srcOrd")
                    .and_then(|value| value.parse::<u32>().ok())
                    .unwrap_or(u32::MAX);
                connections.entry(src.to_owned()).or_default().push((
                    ord,
                    *connection_order,
                    dest.to_owned(),
                ));
                *connection_order += 1;
            }
        }
        _ => {}
    }
    for child in element.child_elements() {
        collect_diagram_data(child, points, connections, connection_order, depth + 1);
    }
}

fn build_point_subtree<'a>(
    id: &str,
    by_id: &HashMap<&'a str, &'a RawDiagramPoint>,
    connections: &HashMap<String, Vec<(u32, usize, String)>>,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Vec<DiagramTreeNode> {
    if depth > MAX_DIAGRAM_DEPTH
        || visited.len() >= MAX_DIAGRAM_SHAPES
        || !visited.insert(id.to_owned())
    {
        return Vec::new();
    }
    let mut children = Vec::new();
    if let Some(edges) = connections.get(id) {
        for (_, _, dest) in edges {
            children.extend(build_point_subtree(
                dest,
                by_id,
                connections,
                visited,
                depth + 1,
            ));
            if visited.len() >= MAX_DIAGRAM_SHAPES {
                break;
            }
        }
    }
    if let Some(point) = by_id.get(id)
        && !point.is_doc
        && !point.paragraphs.is_empty()
    {
        vec![DiagramTreeNode {
            paragraphs: point.paragraphs.clone(),
            children,
        }]
    } else {
        children
    }
}

fn collect_point_paragraphs(element: &XmlElement) -> Vec<String> {
    let mut paragraphs = Vec::new();
    collect_paragraphs_from_element(element, &mut paragraphs, 0);
    if paragraphs.is_empty() {
        let text = collect_point_text(element, 0).trim().to_owned();
        if !text.is_empty() {
            paragraphs.push(text);
        }
    }
    paragraphs
}

fn collect_paragraphs_from_element(
    element: &XmlElement,
    paragraphs: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_DIAGRAM_DEPTH || paragraphs.len() >= MAX_DIAGRAM_SHAPES {
        return;
    }
    if element.local_name() == "p" {
        let text = collect_point_text(element, depth + 1).trim().to_owned();
        if !text.is_empty() {
            paragraphs.push(text);
        }
        return;
    }
    for child in element.child_elements() {
        collect_paragraphs_from_element(child, paragraphs, depth + 1);
    }
}

fn collect_point_text(element: &XmlElement, depth: usize) -> String {
    if depth > MAX_DIAGRAM_DEPTH {
        return String::new();
    }
    let mut text = String::new();
    if element.local_name() == "t" && element.child_elements().next().is_none() {
        text.push_str(&element.text_content());
    }
    for child in element.child_elements() {
        text.push_str(&collect_point_text(child, depth + 1));
    }
    text
}

fn build_diagram_boxes(nodes: &[DiagramTreeNode], kind: BasicLayout) -> Vec<DiagramBox> {
    let mut boxes = Vec::new();
    match kind {
        BasicLayout::List => {
            for node in nodes.iter().take(MAX_DIAGRAM_SHAPES) {
                let mut paragraphs: Vec<(u32, String)> = node
                    .paragraphs
                    .iter()
                    .take(MAX_DIAGRAM_SHAPES)
                    .map(|text| (0, text.clone()))
                    .collect();
                append_bullet_children(&node.children, &mut paragraphs, 1);
                if !paragraphs.is_empty() {
                    boxes.push(DiagramBox { paragraphs });
                }
            }
        }
        BasicLayout::Process | BasicLayout::Hierarchy => {
            flatten_nodes_to_boxes(nodes, &mut boxes, 0);
        }
    }
    boxes
}

fn append_bullet_children(
    children: &[DiagramTreeNode],
    paragraphs: &mut Vec<(u32, String)>,
    depth: usize,
) {
    if depth > MAX_DIAGRAM_DEPTH || paragraphs.len() >= MAX_DIAGRAM_SHAPES {
        return;
    }
    let level = (depth as u32).min(8);
    for child in children {
        for text in &child.paragraphs {
            if paragraphs.len() >= MAX_DIAGRAM_SHAPES {
                return;
            }
            paragraphs.push((level, text.clone()));
        }
        append_bullet_children(&child.children, paragraphs, depth + 1);
    }
}

fn flatten_nodes_to_boxes(nodes: &[DiagramTreeNode], boxes: &mut Vec<DiagramBox>, depth: usize) {
    if depth > MAX_DIAGRAM_DEPTH || boxes.len() >= MAX_DIAGRAM_SHAPES {
        return;
    }
    for node in nodes {
        if boxes.len() >= MAX_DIAGRAM_SHAPES {
            return;
        }
        let paragraphs: Vec<(u32, String)> = node
            .paragraphs
            .iter()
            .take(MAX_DIAGRAM_SHAPES)
            .map(|text| (0, text.clone()))
            .collect();
        if !paragraphs.is_empty() {
            boxes.push(DiagramBox { paragraphs });
        }
        flatten_nodes_to_boxes(&node.children, boxes, depth + 1);
    }
}

fn layout_linear(
    items: &[DiagramBox],
    frame_width: f64,
    frame_height: f64,
    kind: BasicLayout,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Vec<ShapeNode>, PptxError> {
    let count = items.len() as f64;
    let gap = (frame_width * 0.04)
        .min(182_880.0)
        .min(frame_width * 0.5 / (count + 1.0));
    let width = ((frame_width - gap * (count + 1.0)) / count).max(1.0);
    let height = (frame_height * 0.45).max(1.0);
    let y = ((frame_height - height) / 2.0).max(0.0);
    let shape_type = if matches!(kind, BasicLayout::Process) {
        "chevron"
    } else {
        "roundRect"
    };
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            fallback_shape(
                index,
                item,
                shape_type,
                gap + index as f64 * (width + gap),
                y,
                width,
                height,
                part,
                budget,
            )
        })
        .collect()
}

fn layout_hierarchy(
    items: &[DiagramBox],
    frame_width: f64,
    frame_height: f64,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Vec<ShapeNode>, PptxError> {
    let mut shapes = Vec::with_capacity(items.len());
    let top_width = (frame_width * 0.38).max(1.0);
    let height = (frame_height * 0.22).max(1.0);
    shapes.push(fallback_shape(
        0,
        &items[0],
        "roundRect",
        ((frame_width - top_width) / 2.0).max(0.0),
        frame_height * 0.08,
        top_width,
        height,
        part,
        budget,
    )?);
    let children = &items[1..];
    if children.is_empty() {
        return Ok(shapes);
    }
    let count = children.len() as f64;
    let gap = (frame_width * 0.04)
        .min(182_880.0)
        .min(frame_width * 0.5 / (count + 1.0));
    let child_width = ((frame_width - gap * (count + 1.0)) / count).max(1.0);
    let y = frame_height * 0.58;
    for (index, child) in children.iter().enumerate() {
        shapes.push(fallback_shape(
            index + 1,
            child,
            "roundRect",
            gap + index as f64 * (child_width + gap),
            y,
            child_width,
            height,
            part,
            budget,
        )?);
    }
    Ok(shapes)
}

#[allow(clippy::too_many_arguments)]
fn fallback_shape(
    index: usize,
    item: &DiagramBox,
    shape_type: &str,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<ShapeNode, PptxError> {
    budget.charge_shape(part)?;
    let has_bullets = item.paragraphs.iter().any(|(level, _)| *level > 0);
    let mut paragraphs = Vec::with_capacity(item.paragraphs.len());
    for (level, text) in &item.paragraphs {
        budget.charge_paragraph(part)?;
        budget.charge_run(part)?;
        let is_bullet = *level > 0;
        let align = if is_bullet || has_bullets { "l" } else { "ctr" };
        paragraphs.push(TextParagraph {
            properties: ParagraphProperties {
                alignment: Some(align.to_owned()),
                level: *level,
                bullet: is_bullet.then(|| Bullet::Character {
                    value: "\u{2022}".to_owned(),
                }),
                ..ParagraphProperties::default()
            },
            runs: vec![TextRun {
                text: text.clone(),
                properties: RunProperties {
                    font_size_pt: Some(18.0),
                    color: Some(ColorValue {
                        theme_color: Some("lt1".to_owned()),
                        ..ColorValue::default()
                    }),
                    ..RunProperties::default()
                },
                field_id: None,
                field_type: None,
                line_break: false,
            }],
            end_properties: None,
        });
    }
    Ok(ShapeNode::Shape(Shape {
        base: ShapeBase {
            id: (index + 1) as u32,
            name: format!("Diagram Shape {}", index + 1),
            title: None,
            description: None,
            decorative: false,
            hidden: false,
            placeholder: None,
            transform: ShapeTransform {
                x: x.round() as i64,
                y: y.round() as i64,
                width: width.round().max(1.0) as i64,
                height: height.round().max(1.0) as i64,
                ..ShapeTransform::default()
            },
        },
        has_preset_geometry: true,
        geometry: shape_type.to_owned(),
        paths: Vec::new(),
        adjust_values: BTreeMap::new(),
        use_bg_fill: false,
        style: None,
        fill: Some(ShapeFill {
            fill_type: "solid".to_owned(),
            color: Some(ColorValue {
                theme_color: Some("accent1".to_owned()),
                ..ColorValue::default()
            }),
            gradient: None,
            pattern: None,
        }),
        picture_fill: None,
        outline: Some(ShapeOutline {
            width: Some(9_525.0),
            color: Some(ColorValue {
                theme_color: Some("dk1".to_owned()),
                ..ColorValue::default()
            }),
            ..ShapeOutline::default()
        }),
        effects: None,
        text: Some(TextBody {
            anchor: Some("ctr".to_owned()),
            vertical: None,
            compat_line_spacing: None,
            space_first_last_para: None,
            autofit: Some(TextAutofit::Normal {
                font_scale: None,
                line_space_reduction: None,
            }),
            wrap: Some(true),
            vertical_overflow: None,
            horizontal_overflow: None,
            num_col: None,
            spc_col: None,
            rtl_col: None,
            inset_left: None,
            inset_top: None,
            inset_right: None,
            inset_bottom: None,
            list_style: Vec::new(),
            default_list_style: None,
            paragraphs,
        }),
    }))
}

fn parse_shape_children(
    parent: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
    previews: &BTreeMap<String, PictureFill>,
    patterns: bool,
) -> Result<Vec<ShapeNode>, PptxError> {
    let mut shapes = Vec::new();
    for child in parent.child_elements() {
        if child.local_name() == "AlternateContent" {
            if let Some(branch) = alternate_content_branch(child) {
                shapes.extend(parse_shape_children(
                    branch,
                    relationships,
                    part,
                    budget,
                    elements,
                    previews,
                    patterns,
                )?);
            }
            continue;
        }
        let shape = match child.local_name() {
            "cxnSp" if elements == ShapeElements::WithoutConnectors => None,
            "sp" | "cxnSp" => Some(ShapeNode::Shape(parse_shape(
                child,
                relationships,
                part,
                budget,
                patterns,
            )?)),
            "pic" => Some(ShapeNode::Picture(parse_picture(
                child,
                relationships,
                part,
                budget,
            )?)),
            "graphicFrame" => Some(ShapeNode::GraphicFrame(parse_graphic_frame(
                child,
                relationships,
                part,
                budget,
                previews,
            )?)),
            "grpSp" => Some(ShapeNode::Group(parse_group(
                child,
                relationships,
                part,
                budget,
                elements,
                previews,
                patterns,
            )?)),
            _ => None,
        };
        if let Some(shape) = shape {
            shapes.push(shape);
        }
    }
    Ok(shapes)
}

fn parse_shape(
    element: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    patterns: bool,
) -> Result<Shape, PptxError> {
    budget.charge_shape(part)?;
    let properties = element.child("spPr");
    let transform = properties.and_then(|value| value.child("xfrm"));
    let fill = properties.and_then(if patterns && element.local_name() == "sp" {
        parse_pattern_capable_fill
    } else {
        parse_fill
    });
    Ok(Shape {
        paths: properties
            .filter(|value| value.child("prstGeom").is_none())
            .and_then(|value| value.child("custGeom"))
            .and_then(|custom| {
                parse_custom_geometry(custom, parse_custom_shape_extent(transform), budget)
            })
            .unwrap_or_default(),
        base: parse_base(
            element
                .child("nvSpPr")
                .or_else(|| element.child("nvCxnSpPr")),
            transform,
        ),
        geometry: parse_geometry(properties),
        has_preset_geometry: properties.is_some_and(|value| value.child("prstGeom").is_some()),
        use_bg_fill: element.attribute("useBgFill").is_some_and(parse_bool),
        adjust_values: parse_adjust_values(properties, parse_shape_extent(transform)),
        picture_fill: properties
            .and_then(|value| parse_picture_fill(value, relationships))
            .map(Box::new),
        outline: properties.and_then(parse_outline),
        effects: properties.and_then(parse_effects),
        style: parse_shape_style(
            element.child("style"),
            properties,
            fill.as_ref().is_some_and(|fill| fill.pattern.is_some()),
        )
        .map(Box::new),
        fill,
        text: element
            .child("txBody")
            .map(|body| parse_text_body_raw(body, part, budget))
            .transpose()?,
    })
}

fn parse_picture(
    element: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Picture, PptxError> {
    budget.charge_shape(part)?;
    let properties = element.child("spPr");
    let blip_fill = element.child("blipFill").or_else(|| {
        element
            .child("AlternateContent")
            .and_then(alternate_content_branch)
            .and_then(|branch| branch.child("blipFill"))
    });
    let relationship_id = blip_fill
        .and_then(|value| value.child("blip"))
        .and_then(|blip| blip_relationship_id(blip, relationships))
        .map(str::to_owned);
    let media_part_path = relationship_id
        .as_deref()
        .and_then(|id| relationship_target(relationships, id));
    let transform = properties.and_then(|value| value.child("xfrm"));
    Ok(Picture {
        paths: properties
            .filter(|value| value.child("prstGeom").is_none())
            .and_then(|value| value.child("custGeom"))
            .and_then(|custom| {
                parse_custom_geometry(custom, parse_custom_shape_extent(transform), budget)
            })
            .unwrap_or_default(),
        base: parse_base(element.child("nvPicPr"), transform),
        aspect_ratio_locked: element
            .child("nvPicPr")
            .and_then(|value| value.child("cNvPicPr"))
            .and_then(|value| value.child("picLocks"))
            .and_then(|value| value.attribute("noChangeAspect"))
            .is_some_and(parse_bool),
        relationship_id,
        media_part_path,
        crop: parse_crop(blip_fill.and_then(|value| value.child("srcRect"))),
        effects: parse_blip_effects(blip_fill.and_then(|value| value.child("blip"))),
        geometry: parse_geometry(properties),
        adjust_values: parse_adjust_values(properties, parse_shape_extent(transform)),
        fill: properties.and_then(parse_fill),
        outline: properties.and_then(parse_outline),
        shape_effects: properties.and_then(parse_effects),
        style: parse_shape_style(element.child("style"), properties, false).map(Box::new),
    })
}

/// The `a:ext` uri Office writes a blip's SVG relationship under.
const SVG_BLIP_EXTENSION_URI: &str = "{96DAC541-7B7A-43D3-8B79-37D633B846F1}";

/// The image one `a:blip` embeds: its own relationship, else the one its SVG
/// extension carries.
fn blip_relationship_id<'a>(
    blip: &'a XmlElement,
    relationships: &[Relationship],
) -> Option<&'a str> {
    let own = embed_relationship_id(blip);
    let svg = svg_blip(blip).and_then(embed_relationship_id);
    [own, svg]
        .into_iter()
        .flatten()
        .find(|id| relationship_target(relationships, id).is_some())
        .or(own)
        .or(svg)
}

fn embed_relationship_id(element: &XmlElement) -> Option<&str> {
    element
        .attribute("r:embed")
        .or_else(|| element.attribute_local("embed"))
        .filter(|id| !id.is_empty())
}

fn svg_blip(blip: &XmlElement) -> Option<&XmlElement> {
    blip.child("extLst")?
        .children_named("ext")
        .filter(|extension| {
            extension
                .attribute("uri")
                .is_some_and(|uri| uri.eq_ignore_ascii_case(SVG_BLIP_EXTENSION_URI))
        })
        .find_map(|extension| extension.child("svgBlip"))
}

/// Reads supported bitmap effects in document order.
fn parse_blip_effects(blip: Option<&XmlElement>) -> Vec<BlipEffect> {
    let Some(blip) = blip else {
        return Vec::new();
    };
    blip.child_elements()
        .filter_map(|child| match child.local_name() {
            "biLevel" => Some(BlipEffect::BiLevel {
                threshold: percentage_attribute(child, "thresh").unwrap_or(0.5),
            }),
            "grayscl" => Some(BlipEffect::Grayscale),
            "alphaModFix" => Some(BlipEffect::Alpha {
                amount: percentage_attribute(child, "amt").unwrap_or(1.0),
            }),
            "lum" => Some(BlipEffect::Luminance {
                brightness: fixed_percentage_attribute(child, "bright").unwrap_or(0.0),
                contrast: fixed_percentage_attribute(child, "contrast").unwrap_or(0.0),
            }),
            "duotone" => {
                let mut colors = child.child_elements().filter_map(parse_color_element);
                Some(BlipEffect::Duotone {
                    shadow: colors.next(),
                    highlight: colors.next(),
                })
            }
            "clrChange" => Some(BlipEffect::ColorChange {
                from: child.child("clrFrom").and_then(parse_color_container),
                to: child.child("clrTo").and_then(parse_color_container),
                use_alpha: child.attribute("useA").map(parse_bool).unwrap_or(true),
            }),
            _ => None,
        })
        .take(16)
        .collect()
}

fn parse_graphic_frame(
    element: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    previews: &BTreeMap<String, PictureFill>,
) -> Result<GraphicFrame, PptxError> {
    budget.charge_shape(part)?;
    let base = parse_base(element.child("nvGraphicFramePr"), element.child("xfrm"));
    let data = element
        .child("graphic")
        .and_then(|value| value.child("graphicData"));
    let frame_data = if let Some(table) = data.and_then(|value| value.child("tbl")) {
        GraphicFrameData::Table(parse_table(table, relationships, part, budget)?)
    } else if let Some(chart) =
        data.and_then(|value| value.descendants_named("chart").first().copied())
    {
        let relationship_id = chart
            .attribute("r:id")
            .or_else(|| chart.attribute_local("id"))
            .unwrap_or_default()
            .to_owned();
        GraphicFrameData::Chart {
            part_path: relationship_target(relationships, &relationship_id),
            relationship_id,
        }
    } else if let Some(ids) =
        data.and_then(|value| value.descendants_named("relIds").first().copied())
    {
        let relationship_ids = ids
            .attributes
            .iter()
            .filter(|(key, _)| key.starts_with("r:"))
            .map(|(_, value)| value.clone())
            .collect();
        let data_id = ids
            .attribute("r:dm")
            .or_else(|| ids.attribute_local("dm"))
            .unwrap_or_default();
        GraphicFrameData::Diagram {
            drawing_part_path: diagram_drawing_target(relationships, data_id),
            relationship_ids,
        }
    } else {
        let uri = data.and_then(|value| value.attribute("uri"));
        let object = data
            .filter(|_| uri == Some("http://schemas.openxmlformats.org/presentationml/2006/ole"))
            .and_then(|value| {
                value
                    .child("AlternateContent")
                    .and_then(|alternate| alternate.child("Fallback"))
                    .unwrap_or(value)
                    .child("oleObj")
            });
        let picture = object
            .and_then(|object| object.child("pic"))
            .map(|picture| parse_picture(picture, relationships, part, budget))
            .transpose()?
            .or_else(|| {
                let preview = object
                    .and_then(|object| object.attribute("spid"))
                    .and_then(|spid| previews.get(spid))?;
                Some(Picture {
                    base: base.clone(),
                    aspect_ratio_locked: false,
                    relationship_id: None,
                    media_part_path: preview.media_part_path.clone(),
                    crop: PictureCrop::default(),
                    effects: Vec::new(),
                    geometry: "rect".to_owned(),
                    paths: Vec::new(),
                    adjust_values: BTreeMap::new(),
                    fill: None,
                    outline: None,
                    shape_effects: None,
                    style: None,
                })
            })
            .map(Box::new);
        GraphicFrameData::Unknown {
            uri: uri.map(str::to_owned),
            picture,
        }
    };
    Ok(GraphicFrame {
        base,
        data: frame_data,
    })
}

fn parse_table(
    table: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Table, PptxError> {
    let mut rows = Vec::new();
    for row in table.children_named("tr") {
        let mut cells = Vec::new();
        for cell in row.children_named("tc") {
            if !exav_render_ooxml::shim::guard::memory(1_024) {
                break;
            }
            cells.push(parse_table_cell(cell, relationships, part, budget)?);
        }
        rows.push(TableRow {
            height: numeric_attribute(Some(row), "h").unwrap_or_default().max(0),
            cells,
        });
    }
    Ok(Table {
        grid: table
            .child("tblGrid")
            .into_iter()
            .flat_map(|grid| grid.children_named("gridCol"))
            .take_while(|_| exav_render_ooxml::shim::guard::memory(64))
            .map(|column| {
                numeric_attribute(Some(column), "w")
                    .unwrap_or_default()
                    .max(0)
            })
            .collect(),
        properties: parse_table_properties(table.child("tblPr")),
        rows,
    })
}

fn parse_table_properties(properties: Option<&XmlElement>) -> TableProperties {
    let flag = |name: &str| {
        properties
            .and_then(|value| value.attribute(name))
            .is_some_and(parse_bool)
    };
    TableProperties {
        first_row: flag("firstRow"),
        last_row: flag("lastRow"),
        first_col: flag("firstCol"),
        last_col: flag("lastCol"),
        band_row: flag("bandRow"),
        band_col: flag("bandCol"),
        style_id: properties
            .and_then(|value| value.child("tableStyleId"))
            .map(|value| value.text_content())
            .filter(|value| !value.is_empty()),
    }
}

fn parse_table_cell(
    cell: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<TableCell, PptxError> {
    let properties = cell.child("tcPr");
    let mut text = cell
        .child("txBody")
        .map(|body| parse_text_body(body, part, budget))
        .transpose()?
        .unwrap_or_default();
    apply_cell_text_properties(&mut text, properties);
    let merged = ["hMerge", "vMerge"]
        .iter()
        .any(|name| cell.attribute(name).is_some_and(parse_bool));
    Ok(TableCell {
        text,
        grid_span: span_attribute(cell, "gridSpan"),
        row_span: span_attribute(cell, "rowSpan"),
        merged,
        fill: properties.and_then(parse_fill),
        picture_fill: properties.and_then(|value| parse_picture_fill(value, relationships)),
        borders: parse_cell_borders(properties),
    })
}

/// `a:tcPr` outranks the cell's own `a:bodyPr`, which PowerPoint ignores.
fn apply_cell_text_properties(text: &mut TextBody, properties: Option<&XmlElement>) {
    let Some(properties) = properties else {
        return;
    };
    if let Some(anchor) = properties.attribute("anchor") {
        text.anchor = Some(anchor.to_owned());
    }
    if let Some(vertical) = properties.attribute("vert") {
        text.vertical = Some(vertical.to_owned());
    }
    text.inset_left = numeric_attribute(Some(properties), "marL").or(text.inset_left);
    text.inset_top = numeric_attribute(Some(properties), "marT").or(text.inset_top);
    text.inset_right = numeric_attribute(Some(properties), "marR").or(text.inset_right);
    text.inset_bottom = numeric_attribute(Some(properties), "marB").or(text.inset_bottom);
}

fn parse_cell_borders(properties: Option<&XmlElement>) -> TableCellBorders {
    let border = |name: &str| {
        properties
            .and_then(|value| value.child(name))
            .and_then(parse_line_element)
    };
    TableCellBorders {
        left: border("lnL"),
        top: border("lnT"),
        right: border("lnR"),
        bottom: border("lnB"),
    }
}

fn span_attribute(element: &XmlElement, name: &str) -> u32 {
    element
        .attribute(name)
        .and_then(|value| value.parse().ok())
        .filter(|value| *value > 0)
        .unwrap_or(1)
}

fn parse_group(
    element: &XmlElement,
    relationships: &[Relationship],
    part: &str,
    budget: &mut ParseBudget<'_>,
    elements: ShapeElements,
    previews: &BTreeMap<String, PictureFill>,
    patterns: bool,
) -> Result<GroupShape, PptxError> {
    budget.charge_shape(part)?;
    let own_fill = element.child("grpSpPr").and_then(parse_fill);
    let mut children = parse_shape_children(
        element,
        relationships,
        part,
        budget,
        elements,
        previews,
        patterns,
    )?;
    if let Some(fill) = own_fill
        .as_ref()
        .filter(|fill| fill.fill_type != GROUP_FILL)
    {
        resolve_group_fill(&mut children, Some(fill));
    }
    Ok(GroupShape {
        base: parse_base(
            element.child("nvGrpSpPr"),
            element
                .child("grpSpPr")
                .and_then(|value| value.child("xfrm")),
        ),
        children,
    })
}

fn parse_base(non_visual: Option<&XmlElement>, transform: Option<&XmlElement>) -> ShapeBase {
    let common = non_visual.and_then(|value| value.child("cNvPr"));
    let placeholder = non_visual
        .and_then(|value| value.child("nvPr"))
        .and_then(|value| value.child("ph"))
        .map(parse_placeholder);
    ShapeBase {
        id: common
            .and_then(|value| value.attribute("id"))
            .and_then(|value| value.parse().ok())
            .unwrap_or_default(),
        name: common
            .and_then(|value| value.attribute("name"))
            .unwrap_or_default()
            .chars()
            .take(256)
            .collect(),
        title: common
            .and_then(|value| value.attribute("title"))
            .map(str::to_owned),
        description: common
            .and_then(|value| value.attribute("descr"))
            .map(str::to_owned),
        decorative: common.is_some_and(is_decorative),
        hidden: common
            .and_then(|value| value.attribute("hidden"))
            .is_some_and(parse_bool),
        placeholder,
        transform: parse_transform(transform),
    }
}

fn is_decorative(common: &XmlElement) -> bool {
    let Some(extensions) = common.child("extLst") else {
        return false;
    };
    for extension in extensions.children_named("ext") {
        if extension.attribute("uri") != Some("{C183D7F6-B498-43B3-948B-1728B52AA6E4}") {
            continue;
        }
        for decorative in extension.children_named("decorative") {
            if matches!(decorative.attribute("val"), Some("1" | "true")) {
                return true;
            }
        }
    }
    false
}

fn parse_placeholder(element: &XmlElement) -> Placeholder {
    Placeholder {
        placeholder_type: element.attribute("type").map(str::to_owned),
        index: element
            .attribute("idx")
            .and_then(|value| value.parse().ok()),
        orientation: element.attribute("orient").map(str::to_owned),
        size: element.attribute("sz").map(str::to_owned),
    }
}

fn parse_transform(element: Option<&XmlElement>) -> ShapeTransform {
    let Some(element) = element else {
        return ShapeTransform::default();
    };
    let offset = element.child("off");
    let extent = element.child("ext");
    let child_offset = element.child("chOff");
    let child_extent = element.child("chExt");
    ShapeTransform {
        x: numeric_attribute(offset, "x").unwrap_or_default(),
        y: numeric_attribute(offset, "y").unwrap_or_default(),
        width: numeric_attribute(extent, "cx").unwrap_or_default(),
        height: numeric_attribute(extent, "cy").unwrap_or_default(),
        rotation_deg: element
            .attribute("rot")
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite())
            .map(|value| value / 60_000.0)
            .unwrap_or_default(),
        flip_h: element.attribute("flipH").is_some_and(parse_bool),
        flip_v: element.attribute("flipV").is_some_and(parse_bool),
        child_x: numeric_attribute(child_offset, "x"),
        child_y: numeric_attribute(child_offset, "y"),
        child_width: numeric_attribute(child_extent, "cx"),
        child_height: numeric_attribute(child_extent, "cy"),
    }
}

fn parse_geometry(properties: Option<&XmlElement>) -> String {
    properties
        .and_then(|value| value.child("prstGeom"))
        .and_then(|value| value.attribute("prst"))
        .map(str::to_owned)
        .or_else(|| {
            properties
                .and_then(|value| value.child("custGeom"))
                .map(|_| "custom".to_owned())
        })
        .unwrap_or_else(|| "rect".to_owned())
}

fn parse_shape_extent(transform: Option<&XmlElement>) -> Option<(f64, f64)> {
    let extent = transform?.child("ext")?;
    let width = numeric_attribute(Some(extent), "cx")?;
    let height = numeric_attribute(Some(extent), "cy")?;
    (width > 0 && height > 0).then_some((width as f64, height as f64))
}

fn parse_custom_shape_extent(transform: Option<&XmlElement>) -> Option<(f64, f64)> {
    let extent = transform?.child("ext")?;
    let width = numeric_attribute(Some(extent), "cx")?;
    let height = numeric_attribute(Some(extent), "cy")?;
    (width >= 0 && height >= 0).then_some((width as f64, height as f64))
}

fn parse_adjust_values(
    properties: Option<&XmlElement>,
    extent: Option<(f64, f64)>,
) -> BTreeMap<String, f64> {
    let Some(adjustment_list) = properties
        .and_then(|value| value.child("prstGeom"))
        .and_then(|value| value.child("avLst"))
    else {
        return BTreeMap::new();
    };
    let mut values = extent.map(standard_guide_values).unwrap_or_default();
    let mut adjustments = BTreeMap::new();
    for guide in adjustment_list
        .child_elements()
        .filter(|value| value.local_name() == "gd")
    {
        let (Some(name), Some(formula)) = (guide.attribute("name"), guide.attribute("fmla")) else {
            continue;
        };
        let Some(value) = evaluate_guide_formula(formula, &values) else {
            continue;
        };
        values.insert(name.to_owned(), value);
        let denominator = if value.extent_power == 0.0 {
            ADJUSTMENT_SCALE
        } else {
            let Some((width, height)) = extent else {
                continue;
            };
            fmath::pow(width.min(height), value.extent_power)
        };
        let adjustment = value.value / denominator;
        if adjustment.is_finite() {
            adjustments.insert(name.to_owned(), adjustment);
        }
    }
    adjustments
}

pub(crate) fn standard_guide_values((width, height): (f64, f64)) -> BTreeMap<String, GuideValue> {
    let short = width.min(height);
    let long = width.max(height);
    let mut values = BTreeMap::from([
        ("w".to_owned(), GuideValue::extent(width)),
        ("h".to_owned(), GuideValue::extent(height)),
        ("ss".to_owned(), GuideValue::extent(short)),
        ("ls".to_owned(), GuideValue::extent(long)),
        ("hc".to_owned(), GuideValue::extent(width / 2.0)),
        ("vc".to_owned(), GuideValue::extent(height / 2.0)),
        ("l".to_owned(), GuideValue::extent(0.0)),
        ("t".to_owned(), GuideValue::extent(0.0)),
        ("r".to_owned(), GuideValue::extent(width)),
        ("b".to_owned(), GuideValue::extent(height)),
    ]);
    for divisor in [2, 3, 4, 5, 6, 8, 10, 12, 32] {
        values.insert(
            format!("wd{divisor}"),
            GuideValue::extent(width / divisor as f64),
        );
    }
    for divisor in [2, 3, 4, 5, 6, 8] {
        values.insert(
            format!("hd{divisor}"),
            GuideValue::extent(height / divisor as f64),
        );
    }
    for divisor in [2, 4, 6, 8, 16, 32] {
        values.insert(
            format!("ssd{divisor}"),
            GuideValue::extent(short / divisor as f64),
        );
    }
    let circle = 360.0 * ANGLE_UNITS_PER_DEGREE;
    for (name, numerator, denominator) in [
        ("cd2", 1.0, 2.0),
        ("cd4", 1.0, 4.0),
        ("cd8", 1.0, 8.0),
        ("3cd4", 3.0, 4.0),
        ("3cd8", 3.0, 8.0),
        ("5cd8", 5.0, 8.0),
        ("7cd8", 7.0, 8.0),
    ] {
        values.insert(
            name.to_owned(),
            GuideValue::scalar(circle * numerator / denominator),
        );
    }
    values
}

pub(crate) fn evaluate_guide_formula(
    formula: &str,
    values: &BTreeMap<String, GuideValue>,
) -> Option<GuideValue> {
    let mut tokens = formula.split_whitespace();
    let operator = tokens.next()?;
    let operands = tokens
        .map(|token| guide_operand(token, values))
        .collect::<Option<Vec<_>>>()?;
    let result = match (operator, operands.as_slice()) {
        ("val", [x]) => *x,
        ("*/", [x, y, z]) if z.value != 0.0 => GuideValue {
            value: x.value * y.value / z.value,
            extent_power: x.extent_power + y.extent_power - z.extent_power,
        },
        ("+-", [x, y, z]) => GuideValue {
            value: x.value + y.value - z.value,
            extent_power: additive_extent_power(&[*x, *y, *z]),
        },
        ("+/", [x, y, z]) if z.value != 0.0 => GuideValue {
            value: (x.value + y.value) / z.value,
            extent_power: additive_extent_power(&[*x, *y]) - z.extent_power,
        },
        ("?:", [x, y, z]) => {
            if x.value > 0.0 {
                *y
            } else {
                *z
            }
        }
        ("abs", [x]) => GuideValue {
            value: x.value.abs(),
            ..*x
        },
        ("at2", [x, y]) => {
            GuideValue::scalar(fmath::atan2(y.value, x.value).to_degrees() * ANGLE_UNITS_PER_DEGREE)
        }
        ("cat2", [x, y, z]) => GuideValue {
            value: x.value * fmath::cos(fmath::atan2(z.value, y.value)),
            ..*x
        },
        ("cos", [x, y]) => GuideValue {
            value: x.value * fmath::cos((y.value / ANGLE_UNITS_PER_DEGREE).to_radians()),
            ..*x
        },
        ("max", [x, y]) => {
            if x.value >= y.value {
                *x
            } else {
                *y
            }
        }
        ("min", [x, y]) => {
            if x.value <= y.value {
                *x
            } else {
                *y
            }
        }
        ("mod", [x, y, z]) => GuideValue {
            value: fmath::hypot(fmath::hypot(x.value, y.value), z.value),
            extent_power: additive_extent_power(&[*x, *y, *z]),
        },
        ("pin", [x, y, z]) => {
            if y.value < x.value {
                *x
            } else if y.value > z.value {
                *z
            } else {
                *y
            }
        }
        ("sat2", [x, y, z]) => GuideValue {
            value: x.value * fmath::sin(fmath::atan2(z.value, y.value)),
            ..*x
        },
        ("sin", [x, y]) => GuideValue {
            value: x.value * fmath::sin((y.value / ANGLE_UNITS_PER_DEGREE).to_radians()),
            ..*x
        },
        ("sqrt", [x]) if x.value >= 0.0 => GuideValue {
            value: x.value.sqrt(),
            extent_power: x.extent_power / 2.0,
        },
        ("tan", [x, y]) => GuideValue {
            value: x.value * fmath::tan((y.value / ANGLE_UNITS_PER_DEGREE).to_radians()),
            ..*x
        },
        _ => return None,
    };
    result.value.is_finite().then_some(result)
}

fn additive_extent_power(values: &[GuideValue]) -> f64 {
    values
        .iter()
        .find_map(|value| (value.extent_power != 0.0).then_some(value.extent_power))
        .unwrap_or_default()
}

pub(crate) fn guide_operand(
    token: &str,
    values: &BTreeMap<String, GuideValue>,
) -> Option<GuideValue> {
    token
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .map(GuideValue::scalar)
        .or_else(|| values.get(token).copied())
}

fn parse_background(element: &XmlElement) -> Option<ShapeFill> {
    if let Some(properties) = element.child("bgPr") {
        return parse_pattern_capable_fill(properties).filter(|fill| fill.fill_type != GROUP_FILL);
    }
    element.child("bgRef").map(|reference| ShapeFill {
        fill_type: "theme".to_owned(),
        color: parse_color_container(reference),
        gradient: None,
        pattern: None,
    })
}

/// Parses theme references and explicit fill barriers.
fn parse_shape_style(
    element: Option<&XmlElement>,
    properties: Option<&XmlElement>,
    has_pattern: bool,
) -> Option<ShapeStyle> {
    let reference = |name| {
        element
            .and_then(|element| element.child(name))
            .map(|reference| StyleReference {
                index: reference
                    .attribute("idx")
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_default(),
                color: parse_color_container(reference),
            })
    };
    let unsupported = |element: Option<&XmlElement>, allowed: &[&str]| {
        element.is_some_and(|element| {
            element
                .child_elements()
                .any(|child| is_fill_element(child) && !allowed.contains(&child.local_name()))
        })
    };
    let line = properties.and_then(|value| value.child("ln"));
    let style = ShapeStyle {
        font_color: element
            .and_then(|value| value.child("fontRef"))
            .and_then(parse_color_container),
        fill: reference("fillRef"),
        line: reference("lnRef"),
        effect: reference("effectRef"),
        fill_disabled: !has_pattern
            && unsupported(
                properties,
                &["solidFill", "gradFill", "blipFill", "noFill", "grpFill"],
            ),
        line_disabled: unsupported(line, &["solidFill", "gradFill"])
            || line.is_some_and(|line| {
                line.child("gradFill").is_some() && parse_outline_gradient(line).is_none()
            }),
    };
    (!style.is_empty()).then_some(style)
}

fn is_fill_element(element: &XmlElement) -> bool {
    matches!(
        element.local_name(),
        "noFill" | "solidFill" | "gradFill" | "blipFill" | "pattFill" | "grpFill"
    )
}

fn parse_fill(element: &XmlElement) -> Option<ShapeFill> {
    element.child_elements().find_map(parse_fill_element)
}

fn parse_pattern_capable_fill(element: &XmlElement) -> Option<ShapeFill> {
    if let Some(fill) = parse_fill(element) {
        return Some(fill);
    }
    let pattern = element.child("pattFill")?;
    Some(ShapeFill {
        pattern: Some(PatternFill {
            preset: pattern.attribute("prst").unwrap_or("pct5").to_owned(),
            fg: pattern.child("fgClr").and_then(parse_color_container)?,
            bg: pattern.child("bgClr").and_then(parse_color_container)?,
        }),
        ..ShapeFill::named("pattern")
    })
}

/// Parses a shape or theme fill.
pub(crate) fn parse_fill_element(element: &XmlElement) -> Option<ShapeFill> {
    match element.local_name() {
        "noFill" => Some(ShapeFill::named("none")),
        "solidFill" => Some(ShapeFill {
            fill_type: "solid".to_owned(),
            color: parse_color_container(element),
            gradient: None,
            pattern: None,
        }),
        "gradFill" => Some(parse_gradient_fill(element)),
        "blipFill" => Some(ShapeFill::named("picture")),
        "grpFill" => Some(ShapeFill::named(GROUP_FILL)),
        _ => None,
    }
}

/// Resolves a stretched shape picture fill.
fn parse_picture_fill(element: &XmlElement, relationships: &[Relationship]) -> Option<PictureFill> {
    let fill = element
        .child_elements()
        .find(|child| is_fill_element(child))?;
    picture_fill_element(fill, relationships)
}

/// Resolves one `a:blipFill`, stretched or tiled, wherever it is declared.
pub(crate) fn picture_fill_element(
    fill: &XmlElement,
    relationships: &[Relationship],
) -> Option<PictureFill> {
    if fill.local_name() != "blipFill" {
        return None;
    }
    let relationship_id = fill
        .child("blip")
        .and_then(|blip| blip_relationship_id(blip, relationships))
        .map(str::to_owned)?;
    Some(PictureFill {
        media_part_path: relationship_target(relationships, &relationship_id),
        relationship_id: Some(relationship_id),
        effects: parse_blip_effects(fill.child("blip")),
        crop: parse_crop(fill.child("srcRect")),
        fill_rect: parse_crop(
            fill.child("stretch")
                .and_then(|value| value.child("fillRect")),
        ),
        tile: fill.child("tile").map(|tile| PictureTile {
            scale_x: tile_scale(tile, "sx"),
            scale_y: tile_scale(tile, "sy"),
        }),
    })
}

/// Marker left by `<a:grpFill/>`, standing until an ancestor group resolves it or the tree
/// root clears it.
const GROUP_FILL: &str = "group";

fn fill_slot(node: &mut ShapeNode) -> Option<&mut Option<ShapeFill>> {
    match node {
        ShapeNode::Shape(shape) => Some(&mut shape.fill),
        ShapeNode::Picture(picture) => Some(&mut picture.fill),
        ShapeNode::GraphicFrame(_) | ShapeNode::Group(_) => None,
    }
}

/// Hands `fill` to every descendant still waiting on `<a:grpFill/>`, or clears the marker when
/// there is no group left to inherit from.
fn resolve_group_fill(children: &mut [ShapeNode], fill: Option<&ShapeFill>) {
    for child in children {
        if let Some(slot) = fill_slot(child)
            && slot
                .as_ref()
                .is_some_and(|current| current.fill_type == GROUP_FILL)
        {
            let stops = fill
                .and_then(|fill| fill.gradient.as_ref())
                .map_or(0, |gradient| gradient.stops.len() as u64);
            if exav_render_ooxml::shim::guard::memory(100 * (1 + stops)) {
                *slot = fill.cloned();
            }
        }
        if let ShapeNode::Group(group) = child {
            resolve_group_fill(&mut group.children, fill);
        }
    }
}

pub(crate) fn run_gradient_color(element: &XmlElement) -> Option<ColorValue> {
    let mut stops = parse_gradient_fill(element).gradient?.stops;
    stops.sort_by(|left, right| left.position.total_cmp(&right.position));
    stops.into_iter().next().map(|stop| stop.color)
}

fn parse_gradient_fill(element: &XmlElement) -> ShapeFill {
    let linear = element.child("lin");
    let path = element.child("path");
    let gradient_type = match path.and_then(|value| value.attribute("path")) {
        Some("circle") => "radial",
        Some("rect") => "rectangular",
        Some(_) => "path",
        None => "linear",
    };
    let stops = element
        .child("gsLst")
        .into_iter()
        .flat_map(|list| list.children_named("gs"))
        .filter_map(|stop| {
            Some(GradientStop {
                position: stop
                    .attribute("pos")?
                    .parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite() && (0.0..=100_000.0).contains(value))?,
                color: parse_color_container(stop)?,
            })
        })
        .take(256)
        .collect();
    ShapeFill {
        fill_type: "gradient".to_owned(),
        color: None,
        gradient: Some(GradientFill {
            gradient_type: gradient_type.to_owned(),
            angle: linear
                .and_then(|value| value.attribute("ang"))
                .and_then(|value| value.parse::<f64>().ok())
                .filter(|value| value.is_finite())
                .map(|value| value / 60_000.0),
            stops,
        }),
        pattern: None,
    }
}

fn parse_outline(element: &XmlElement) -> Option<ShapeOutline> {
    let line = element.child("ln")?;
    if line.child("noFill").is_some() {
        return None;
    }
    parse_outline_element(line)
}

pub(crate) fn parse_outline_element(line: &XmlElement) -> Option<ShapeOutline> {
    if line.local_name() != "ln" {
        return None;
    }
    parse_line_element(line)
}

/// Reads a line whatever it is named, for `a:lnL`-style table cell borders.
fn parse_line_element(line: &XmlElement) -> Option<ShapeOutline> {
    if line.child("noFill").is_some() {
        return Some(ShapeOutline::default());
    }
    Some(ShapeOutline {
        width: line.attribute("w").and_then(|value| value.parse().ok()),
        color: line.child("solidFill").and_then(parse_color_container),
        gradient: parse_outline_gradient(line),
        style: line
            .child("prstDash")
            .and_then(|value| value.attribute("val"))
            .map(str::to_owned),
        cap: line.attribute("cap").map(str::to_owned),
        join: line
            .child_elements()
            .find(|value| matches!(value.local_name(), "round" | "bevel" | "miter"))
            .map(|value| value.local_name().to_owned()),
        head_end: line.child("headEnd").map(parse_line_end),
        tail_end: line.child("tailEnd").map(parse_line_end),
    })
}

pub(crate) fn parse_effects(element: &XmlElement) -> Option<ShapeEffects> {
    let list = element.child("effectLst")?;
    let Some(shadow) = list.child("outerShdw") else {
        return Some(ShapeEffects::default());
    };
    Some(ShapeEffects {
        outer_shadow: Some(OuterShadow {
            color: parse_color_container(shadow),
            blur_radius: numeric_attribute(Some(shadow), "blurRad")
                .unwrap_or_default()
                .max(0),
            distance: numeric_attribute(Some(shadow), "dist")
                .unwrap_or_default()
                .max(0),
            direction: numeric_attribute(Some(shadow), "dir").unwrap_or_default(),
            rotate_with_shape: shadow
                .attribute("rotWithShape")
                .is_none_or(|value| value != "0" && value != "false"),
            scale_x: shadow_scale(shadow, "sx"),
            scale_y: shadow_scale(shadow, "sy"),
            alignment: shadow
                .attribute("algn")
                .filter(|value| RECT_ALIGNMENTS.contains(value))
                .unwrap_or("b")
                .to_owned(),
        }),
    })
}

/// `ST_RectAlignment`, the anchor a scaled shadow keeps.
const RECT_ALIGNMENTS: [&str; 9] = ["tl", "t", "tr", "l", "ctr", "r", "bl", "b", "br"];

/// `sx`/`sy`, which are thousandths of a percent and may legitimately exceed 100%.
fn shadow_scale(shadow: &XmlElement, name: &str) -> f64 {
    shadow
        .attribute(name)
        .and_then(|value| value.parse::<i32>().ok())
        .map(|value| f64::from(value) / 100_000.0)
        .unwrap_or(1.0)
}

fn parse_outline_gradient(line: &XmlElement) -> Option<GradientFill> {
    line.child("gradFill")
        .and_then(|fill| parse_gradient_fill(fill).gradient)
        .filter(|gradient| !gradient.stops.is_empty())
}

fn parse_line_end(element: &XmlElement) -> LineEnd {
    LineEnd {
        end_type: element.attribute("type").unwrap_or("none").to_owned(),
        width: element.attribute("w").map(str::to_owned),
        length: element.attribute("len").map(str::to_owned),
    }
}

pub(crate) fn parse_color_container(element: &XmlElement) -> Option<ColorValue> {
    element.child_elements().find_map(parse_color_element)
}

fn parse_color_element(color: &XmlElement) -> Option<ColorValue> {
    let mut parsed = match color.local_name() {
        "srgbClr" => ColorValue {
            rgb: color.attribute("val").map(str::to_owned),
            ..ColorValue::default()
        },
        "schemeClr" => ColorValue {
            theme_color: color.attribute("val").map(normalize_scheme_color),
            ..ColorValue::default()
        },
        "sysClr" => ColorValue {
            rgb: system_color_value(color).map(str::to_owned),
            ..ColorValue::default()
        },
        "prstClr" => ColorValue {
            rgb: color
                .attribute("val")
                .and_then(preset_color)
                .map(str::to_owned),
            ..ColorValue::default()
        },
        _ => return None,
    };
    parsed.transforms = color
        .child_elements()
        .filter_map(|child| {
            exav_render_ooxml::ooxml_drawingml::ColorTransform::from_xml(child.local_name(), child.attribute("val"))
        })
        .take(32)
        .collect();
    Some(parsed)
}

fn normalize_scheme_color(value: &str) -> String {
    match value {
        "tx1" => "text1",
        "tx2" => "text2",
        "bg1" => "background1",
        "bg2" => "background2",
        value => value,
    }
    .to_owned()
}

fn preset_color(value: &str) -> Option<&'static str> {
    match value {
        "black" => Some("000000"),
        "white" => Some("FFFFFF"),
        "red" => Some("FF0000"),
        "green" => Some("008000"),
        "blue" => Some("0000FF"),
        "yellow" => Some("FFFF00"),
        "cyan" => Some("00FFFF"),
        "magenta" => Some("FF00FF"),
        _ => None,
    }
}

fn parse_crop(element: Option<&XmlElement>) -> PictureCrop {
    let Some(element) = element else {
        return PictureCrop::default();
    };
    PictureCrop {
        left: integer_attribute(element, "l").unwrap_or_default(),
        top: integer_attribute(element, "t").unwrap_or_default(),
        right: integer_attribute(element, "r").unwrap_or_default(),
        bottom: integer_attribute(element, "b").unwrap_or_default(),
    }
}

pub(crate) fn parse_text_body(
    element: &XmlElement,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<TextBody, PptxError> {
    let mut body = parse_text_body_raw(element, part, budget)?;
    normalize_text_columns(&mut body, 1);
    Ok(body)
}

pub(crate) fn normalize_text_columns(body: &mut TextBody, inherited_columns: u8) {
    if body.num_col == Some(1) && inherited_columns <= 1 {
        body.num_col = None;
    }
    if body.num_col.unwrap_or(inherited_columns) <= 1 && inherited_columns <= 1 {
        if body.spc_col == Some(0) {
            body.spc_col = None;
        }
        if body.rtl_col == Some(false) {
            body.rtl_col = None;
        }
    }
}

fn parse_text_body_raw(
    element: &XmlElement,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<TextBody, PptxError> {
    let body_properties = element.child("bodyPr");
    let mut paragraphs = Vec::new();
    for paragraph in element.children_named("p") {
        budget.charge_paragraph(part)?;
        paragraphs.push(parse_text_paragraph(paragraph, part, budget)?);
    }
    Ok(TextBody {
        anchor: body_properties
            .and_then(|value| value.attribute("anchor"))
            .map(str::to_owned),
        vertical: body_properties
            .and_then(|value| value.attribute("vert"))
            .map(str::to_owned),
        num_col: numeric_attribute(body_properties, "numCol")
            .filter(|value| (1..=16).contains(value))
            .map(|value| value as u8),
        spc_col: numeric_attribute(body_properties, "spcCol").filter(|value| *value >= 0),
        rtl_col: body_properties
            .and_then(|value| value.attribute("rtlCol"))
            .map(parse_bool),
        compat_line_spacing: body_properties
            .and_then(|value| value.attribute("compatLnSpc"))
            .map(parse_bool),
        space_first_last_para: body_properties
            .and_then(|value| value.attribute("spcFirstLastPara"))
            .map(parse_bool),
        autofit: body_properties.and_then(parse_text_autofit),
        wrap: body_properties
            .and_then(|value| value.attribute("wrap"))
            .map(|value| value != "none"),
        vertical_overflow: parse_text_overflow(body_properties, "vertOverflow"),
        horizontal_overflow: parse_text_overflow(body_properties, "horzOverflow"),
        inset_left: numeric_attribute(body_properties, "lIns"),
        inset_top: numeric_attribute(body_properties, "tIns"),
        inset_right: numeric_attribute(body_properties, "rIns"),
        inset_bottom: numeric_attribute(body_properties, "bIns"),
        list_style: parse_style_levels(element.child("lstStyle")),
        default_list_style: element
            .child("lstStyle")
            .and_then(|style| style.child("defPPr"))
            .map(|properties| Box::new(parse_paragraph_properties(Some(properties)))),
        paragraphs,
    })
}

fn parse_text_overflow(body: Option<&XmlElement>, name: &str) -> Option<crate::pptx_parse::TextOverflow> {
    match body?.attribute(name)? {
        "overflow" => Some(crate::pptx_parse::TextOverflow::Overflow),
        "clip" => Some(crate::pptx_parse::TextOverflow::Clip),
        "ellipsis" => Some(crate::pptx_parse::TextOverflow::Ellipsis),
        _ => None,
    }
}

fn parse_text_autofit(body_properties: &XmlElement) -> Option<TextAutofit> {
    if body_properties.child("noAutofit").is_some() {
        return Some(TextAutofit::None);
    }
    if body_properties.child("spAutoFit").is_some() {
        return Some(TextAutofit::Shape);
    }
    body_properties
        .child("normAutofit")
        .map(|autofit| TextAutofit::Normal {
            font_scale: percentage_attribute(autofit, "fontScale"),
            line_space_reduction: percentage_attribute(autofit, "lnSpcReduction"),
        })
}

fn percentage_attribute(element: &XmlElement, name: &str) -> Option<f64> {
    element
        .attribute(name)?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && (0.0..=100_000.0).contains(value))
        .map(|value| value / 100_000.0)
}

/// Reads a signed `ST_FixedPercentage` attribute as a fraction.
fn fixed_percentage_attribute(element: &XmlElement, name: &str) -> Option<f64> {
    element
        .attribute(name)?
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
        .map(|value| (value / 100_000.0).clamp(-1.0, 1.0))
}

fn parse_text_paragraph(
    element: &XmlElement,
    part: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<TextParagraph, PptxError> {
    let mut runs = Vec::new();
    for child in element.child_elements() {
        match child.local_name() {
            "r" | "fld" => {
                budget.charge_run(part)?;
                runs.push(parse_text_run(child));
            }
            "br" => {
                budget.charge_run(part)?;
                runs.push(TextRun {
                    text: "\n".to_owned(),
                    properties: parse_run_properties(child.child("rPr")),
                    field_id: None,
                    field_type: None,
                    line_break: true,
                });
            }
            _ => {}
        }
    }
    Ok(TextParagraph {
        properties: parse_paragraph_properties(element.child("pPr")),
        runs,
        end_properties: element
            .child("endParaRPr")
            .map(|value| parse_run_properties(Some(value))),
    })
}

pub fn text_paragraph_properties(xml: &str) -> Result<ParagraphProperties, PptxError> {
    let limits = crate::pptx_parse::xml::ParseLimits::default();
    let mut budget = ParseBudget::new(&limits);
    let paragraph = crate::pptx_parse::xml::parse_xml(xml.as_bytes(), "paragraph", &mut budget)?;
    Ok(parse_paragraph_properties(paragraph.child("pPr")))
}

pub(crate) fn parse_paragraph_properties(element: Option<&XmlElement>) -> ParagraphProperties {
    let Some(element) = element else {
        return ParagraphProperties::default();
    };
    let bullet = if element.child("buNone").is_some() {
        Some(Bullet::None)
    } else if let Some(character) = element.child("buChar") {
        character.attribute("char").map(|value| Bullet::Character {
            value: value.to_owned(),
        })
    } else {
        element.child("buAutoNum").map(|value| Bullet::AutoNumber {
            scheme: value.attribute("type").unwrap_or("arabicPeriod").to_owned(),
            start_at: value
                .attribute("startAt")
                .and_then(|value| value.parse().ok())
                .unwrap_or(1),
            restart: value.attribute("startAt").is_some(),
        })
    };
    ParagraphProperties {
        alignment: element.attribute("algn").map(str::to_owned),
        level: element
            .attribute("lvl")
            .and_then(|value| value.parse().ok())
            .unwrap_or_default(),
        margin_left: numeric_attribute(Some(element), "marL"),
        margin_right: numeric_attribute(Some(element), "marR"),
        indent: numeric_attribute(Some(element), "indent"),
        bullet,
        line_spacing: element.child("lnSpc").and_then(parse_text_spacing),
        space_before: element.child("spcBef").and_then(parse_text_spacing),
        space_after: element.child("spcAft").and_then(parse_text_spacing),
        bullet_font: if element.child("buFontTx").is_some() {
            Some(BulletFont::FollowText)
        } else {
            element
                .child("buFont")
                .and_then(|font| font.attribute("typeface"))
                .map(|font| BulletFont::Typeface(font.to_owned()))
        },
        bullet_color: if element.child("buClrTx").is_some() {
            Some(BulletColor::FollowText)
        } else {
            element
                .child("buClr")
                .and_then(parse_color_container)
                .map(BulletColor::Color)
        },
        bullet_size: if element.child("buSzTx").is_some() {
            Some(BulletSize::FollowText)
        } else if let Some(size) = element.child("buSzPct") {
            percentage_attribute(size, "val")
                .filter(|size| (0.25..=4.0).contains(size))
                .map(BulletSize::Percent)
        } else {
            numeric_attribute(element.child("buSzPts"), "val")
                .filter(|size| (100..=400_000).contains(size))
                .map(|size| BulletSize::Points(size as f64 / 100.0))
        },
        default_tab_size: numeric_attribute(Some(element), "defTabSz").filter(|size| *size > 0),
        tab_stops: element.child("tabLst").map(parse_tab_stops),
        rtl: match element.attribute("rtl") {
            Some("1" | "true") => Some(true),
            Some("0" | "false") => Some(false),
            _ => None,
        },
        default_run: element
            .child("defRPr")
            .map(|value| parse_run_properties(Some(value))),
    }
}

/// `a:tabLst` positions in EMU, ascending. Only left stops are kept: the
/// renderer advances to a position, so a centre, right or decimal stop would
/// be placed as if it were left, and falling back to the default pitch is the
/// smaller error. Negatives and duplicates drop, then the list is capped, so a
/// hostile file cannot grow it and repeats cannot spend the allowance.
fn parse_tab_stops(list: &XmlElement) -> Vec<i64> {
    let mut stops = list
        .children_named("tab")
        .filter(|tab| matches!(tab.attribute("algn"), None | Some("l")))
        .filter_map(|tab| numeric_attribute(Some(tab), "pos"))
        .filter(|position| *position >= 0)
        .collect::<Vec<_>>();
    stops.sort_unstable();
    stops.dedup();
    stops.truncate(MAX_TAB_STOPS);
    stops
}

fn parse_text_spacing(element: &XmlElement) -> Option<LineSpacing> {
    if let Some(percent) = element.child("spcPct") {
        let raw = percent.attribute("val")?;
        let (raw, divisor) = raw
            .strip_suffix('%')
            .map_or((raw, 100_000.0), |value| (value, 100.0));
        return raw
            .parse::<f64>()
            .ok()
            .map(|value| value / divisor)
            .filter(|value| value.is_finite() && (0.0..=132.0).contains(value))
            .map(|value| LineSpacing::Percent { value });
    }
    numeric_attribute(element.child("spcPts"), "val")
        .filter(|value| (0..=158_400).contains(value))
        .map(|value| LineSpacing::Points {
            value: value as f64 / 100.0,
        })
}

fn parse_text_run(element: &XmlElement) -> TextRun {
    TextRun {
        text: element
            .child("t")
            .map(XmlElement::text_content)
            .unwrap_or_default(),
        properties: parse_run_properties(element.child("rPr")),
        field_id: (element.local_name() == "fld")
            .then(|| element.attribute("id").map(str::to_owned))
            .flatten(),
        field_type: (element.local_name() == "fld")
            .then(|| element.attribute("type").map(str::to_owned))
            .flatten(),
        line_break: false,
    }
}

pub(crate) fn parse_run_properties(element: Option<&XmlElement>) -> RunProperties {
    let Some(element) = element else {
        return RunProperties::default();
    };
    RunProperties {
        font_size_pt: element
            .attribute("sz")
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite())
            .map(|value| value / 100.0),
        spacing_pt: element
            .attribute("spc")
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|value| {
                (-MAX_TEXT_SPACING_HUNDREDTHS..=MAX_TEXT_SPACING_HUNDREDTHS).contains(value)
            })
            .map(|value| f64::from(value) / 100.0),
        baseline_pct: element
            .attribute("baseline")
            .and_then(|value| value.parse::<i32>().ok())
            .map(|value| f64::from(value) / 1000.0),
        kern_pt: element
            .attribute("kern")
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|value| (0..=400_000).contains(value))
            .map(|value| f64::from(value) / 100.0),
        bold: element.attribute("b").map(parse_bool),
        italic: element.attribute("i").map(parse_bool),
        underline: element.attribute("u").map(str::to_owned),
        strike: element.attribute("strike").map(str::to_owned),
        caps: element.attribute("cap").and_then(TextCaps::from_attribute),
        font_family: element
            .child("latin")
            .and_then(|value| value.attribute("typeface"))
            .map(str::to_owned),
        east_asian_font_family: element
            .child("ea")
            .and_then(|value| value.attribute("typeface"))
            .map(str::to_owned),
        color: element
            .child("solidFill")
            .and_then(parse_color_container)
            .or_else(|| run_gradient_color(element.child("gradFill")?)),
        language: element.attribute("lang").map(str::to_owned),
        hyperlink_relationship_id: element
            .child("hlinkClick")
            .and_then(|value| {
                value
                    .attribute("r:id")
                    .or_else(|| value.attribute_local("id"))
            })
            .map(str::to_owned),
        hyperlink_action: element
            .child("hlinkClick")
            .and_then(|value| value.attribute("action"))
            .map(str::to_owned),
        effects: parse_effects(element),
    }
}

/// The `ppt/diagrams/drawing#.xml` beside the data part a SmartArt frame names,
/// or the data part itself when the slide omits the drawing relationship.
fn diagram_drawing_target(relationships: &[Relationship], data_id: &str) -> Option<String> {
    let data = relationship_target(relationships, data_id)?;
    let stem = data
        .rsplit_once('/')
        .map_or(data.as_str(), |(_, name)| name)
        .trim_start_matches("data")
        .to_owned();
    relationships
        .iter()
        .filter(|relationship| relationship.has_type("/diagramDrawing"))
        .find_map(|relationship| {
            let target = relationship.resolved_target.clone()?;
            let name = target
                .rsplit_once('/')
                .map_or(target.as_str(), |(_, name)| name);
            name.trim_start_matches("drawing")
                .eq(&stem)
                .then_some(target)
        })
        .or(Some(data))
}

/// `a:tile/@sx` as a fraction; an absent or unusable one leaves the picture at
/// its own size.
fn tile_scale(tile: &XmlElement, name: &str) -> f64 {
    tile.attribute(name)
        .and_then(|value| value.trim().parse::<f64>().ok())
        .map(|value| value / 100_000.0)
        .filter(|value| value.is_finite() && *value > 0.0 && *value <= 100.0)
        .unwrap_or(1.0)
}

fn relationship_target(relationships: &[Relationship], id: &str) -> Option<String> {
    relationships
        .iter()
        .find(|relationship| relationship.id == id)
        .and_then(|relationship| relationship.resolved_target.clone())
}

pub(crate) fn numeric_attribute(element: Option<&XmlElement>, name: &str) -> Option<i64> {
    let value = element?.attribute(name)?.parse::<i64>().ok()?;
    (value.unsigned_abs() <= MAX_SAFE_EMU as u64).then_some(value)
}

fn integer_attribute(element: &XmlElement, name: &str) -> Option<i32> {
    element.attribute(name)?.parse().ok()
}

fn parse_bool(value: &str) -> bool {
    matches!(value, "1" | "true" | "on")
}

