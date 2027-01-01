// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Legacy VML image and watermark parsing.

use base64::Engine as _;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::docx_parse::drawingml::{ShapeFill, ShapeOutline, Transform2D};
use crate::docx_parse::image::{
    Image, ImageCrop, ImageEffect, ImageEffects, ImagePadding, ImagePosition, ImageSize, ImageWrap,
    PositionAxis, placeholder_image,
};
use crate::docx_parse::media::{MediaMap, media_token_index, resolve_image_data};
use crate::docx_parse::relationships::RelationshipMap;
use crate::docx_parse::scalars::ColorValue;
use crate::docx_parse::text_box::{TextBox, TextBoxBodyProperties};
use crate::docx_parse::xml::{ParseBudget, XmlElement, namespaces};

const EMU_PER_PIXEL: f64 = 9_525.0;
const MAX_STYLE_BYTES: usize = 65_536;
const MAX_STYLE_DECLARATIONS: usize = 512;
const MAX_STYLE_KEY_BYTES: usize = 128;
const MAX_STYLE_VALUE_BYTES: usize = 4_096;
const MAX_VML_SHAPES: usize = 10_000;
const MAX_VML_DEPTH: usize = 256;
const MAX_SAFE_EMU: f64 = 1_000_000_000_000.0;

pub type VmlStyle = IndexMap<String, String>;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HorizontalRule {
    pub width: Option<f64>,
    pub width_percent: Option<f64>,
    pub height: f64,
    pub alignment: String,
    pub no_shade: bool,
    pub color: String,
    pub xml: String,
}

pub fn parse_horizontal_rule(picture: &XmlElement) -> Option<HorizontalRule> {
    let mut shapes = Vec::new();
    collect_horizontal_rule_shapes(picture, &IndexMap::new(), 0, &mut shapes);
    let [(shape, bindings)] = shapes.as_slice() else {
        return None;
    };
    if shape.local_name() != "rect"
        || direct_image_data(shape).is_some()
        || !matches!(
            office_attribute(shape, bindings, "hr"),
            Some("t" | "true" | "1")
        )
    {
        return None;
    }
    let style = parse_style_attr(shape.attribute(None, "style"));
    let standard = matches!(
        office_attribute(shape, bindings, "hrstd"),
        Some("t" | "true" | "1")
    );
    let width = (!standard)
        .then(|| css_length_to_px(style.get("width").map(String::as_str)))
        .flatten()
        .filter(|value| *value > 0.0)
        .and_then(pixels_to_emu);
    if width.is_some() {
        return None;
    }
    let width_percent = office_attribute(shape, bindings, "hrpct")
        .and_then(js_number)
        .filter(|value| *value > 0.0 && *value <= 1000.0)
        .map(|value| value / 10.0);
    if !standard && width_percent.is_some() {
        return None;
    }
    let height = css_length_to_px(style.get("height").map(String::as_str))
        .filter(|value| *value > 0.0)
        .and_then(pixels_to_emu)
        .unwrap_or(19_050.0);
    Some(HorizontalRule {
        width,
        width_percent,
        height,
        alignment: match (standard, office_attribute(shape, bindings, "hralign")) {
            (true, _) => "left",
            (_, Some("left")) => "left",
            (_, Some("right")) => "right",
            _ => "center",
        }
        .to_owned(),
        no_shade: matches!(
            office_attribute(shape, bindings, "hrnoshade"),
            Some("t" | "true" | "1")
        ),
        color: normalize_color(shape.attribute(None, "fillcolor")),
        xml: picture.to_raw_inline_xml(),
    })
}

fn collect_horizontal_rule_shapes<'a>(
    element: &'a XmlElement,
    inherited: &IndexMap<&'a str, &'a str>,
    depth: usize,
    output: &mut Vec<(&'a XmlElement, IndexMap<&'a str, &'a str>)>,
) {
    if depth > MAX_VML_DEPTH || output.len() >= MAX_VML_SHAPES {
        return;
    }
    if !exav_render_ooxml::shim::guard::work(8 * inherited.len() as u64) {
        return;
    }
    let mut bindings = inherited.clone();
    for (name, value) in &element.attributes {
        if name == "xmlns" {
            bindings.insert("", value);
        } else if let Some(prefix) = name.strip_prefix("xmlns:") {
            bindings.insert(prefix, value);
        }
    }
    let prefix = element.namespace_prefix().unwrap_or("");
    if (prefix == "v" && !bindings.contains_key(prefix)
        || bindings.get(prefix).copied() == Some(namespaces::V))
        && matches!(
            element.local_name(),
            "shape" | "rect" | "roundrect" | "oval"
        )
    {
        if !exav_render_ooxml::shim::guard::memory(64 * bindings.len() as u64) {
            return;
        }
        output.push((element, bindings.clone()));
    }
    for child in element.child_elements() {
        collect_horizontal_rule_shapes(child, &bindings, depth + 1, output);
        if output.len() >= MAX_VML_SHAPES {
            break;
        }
    }
}

fn office_attribute<'a>(
    element: &'a XmlElement,
    bindings: &IndexMap<&str, &str>,
    local: &str,
) -> Option<&'a str> {
    element.attributes.iter().find_map(|(name, value)| {
        if name == local {
            return Some(value.as_str());
        }
        let (prefix, name) = name.split_once(':')?;
        (name == local
            && (prefix == "o" && !bindings.contains_key(prefix)
                || bindings.get(prefix).copied() == Some(namespaces::O)))
        .then_some(value.as_str())
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Watermark {
    Text {
        text: String,
        font: String,
        color: String,
        semitransparent: bool,
        layout: String,
        #[serde(rename = "fontSize", skip_serializing_if = "Option::is_none")]
        font_size: Option<f64>,
    },
    Picture {
        #[serde(rename = "relId", skip_serializing_if = "Option::is_none")]
        relationship_id: Option<String>,
        #[serde(rename = "mediaPath", skip_serializing_if = "Option::is_none")]
        media_path: Option<String>,
        #[serde(rename = "contentType", skip_serializing_if = "Option::is_none")]
        content_type: Option<String>,
        #[serde(rename = "dataUrl", skip_serializing_if = "Option::is_none")]
        data_url: Option<String>,
        scale: f64,
        washout: bool,
        #[serde(rename = "widthEmu", skip_serializing_if = "Option::is_none")]
        width_emu: Option<f64>,
        #[serde(rename = "heightEmu", skip_serializing_if = "Option::is_none")]
        height_emu: Option<f64>,
    },
}

/// The shape box a text watermark's glyphs are stretched to, as its VML style writes it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatermarkBox {
    pub width_pt: f64,
    pub height_pt: f64,
    pub rotation: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizontal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub horizontal_relative: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vertical: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vertical_relative: Option<String>,
}

/// Parses bounded style declarations with stable first-insertion order.
pub fn parse_style_attr(style: Option<&str>) -> VmlStyle {
    let mut output = VmlStyle::new();
    let Some(style) = style else { return output };
    let style = truncate_utf8(style, MAX_STYLE_BYTES);
    for declaration in style.split(';').take(MAX_STYLE_DECLARATIONS) {
        let Some((key, value)) = declaration.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty()
            || key.len() > MAX_STYLE_KEY_BYTES
            || matches!(key.as_str(), "__proto__" | "prototype" | "constructor")
        {
            continue;
        }
        output.insert(
            key,
            truncate_utf8(value.trim(), MAX_STYLE_VALUE_BYTES).to_owned(),
        );
    }
    output
}

pub fn is_watermark_shape(shape: &XmlElement, id_lower: &str) -> bool {
    if id_lower.contains("watermark") {
        return true;
    }
    if shape
        .attribute(None, "type")
        .unwrap_or_default()
        .contains("_t136")
    {
        return true;
    }
    let image_data = direct_image_data(shape);
    image_data.is_some_and(|image| {
        image.attribute(None, "gain").is_some()
            || image.attribute(Some("o"), "gain").is_some()
            || image.attribute(None, "blacklevel").is_some()
    })
}

/// [`parse_vml_image_content`] reading `media:{n}` sources through `budget`'s
/// media table, where a failed read fails the parse.
pub(crate) fn vml_image_content(
    picture: &XmlElement,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
    budget: Option<&mut ParseBudget<'_>>,
) -> Option<Image> {
    vml_images(picture, relationships, media, budget, 1)
        .into_iter()
        .next()
}

pub(crate) fn vml_image_contents(
    picture: &XmlElement,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
    budget: Option<&mut ParseBudget<'_>>,
) -> Vec<Image> {
    vml_images(picture, relationships, media, budget, MAX_VML_SHAPES)
}

fn vml_images(
    picture: &XmlElement,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
    mut budget: Option<&mut ParseBudget<'_>>,
    limit: usize,
) -> Vec<Image> {
    let images = vml_shape_images(
        picture,
        false,
        relationships,
        media,
        budget.as_deref_mut(),
        limit,
    );
    if !images.is_empty() {
        return images;
    }
    vml_shape_images(picture, true, relationships, media, budget, 1)
}

fn vml_shape_images(
    picture: &XmlElement,
    text_boxes: bool,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
    mut budget: Option<&mut ParseBudget<'_>>,
    limit: usize,
) -> Vec<Image> {
    let mut shapes = Vec::new();
    collect_vml_shapes(picture, None, text_boxes, 0, &mut shapes);
    let mut bound = Vec::new();
    collect_horizontal_rule_shapes(picture, &IndexMap::new(), 0, &mut bound);
    let mut images = Vec::new();
    for (shape, group) in shapes {
        let Some(image_data) = direct_image_data(shape) else {
            continue;
        };
        let relationship_id = image_data
            .attribute(Some("r"), "id")
            .or_else(|| image_data.attribute(Some("r"), "embed"))
            .or_else(|| image_data.attribute(None, "id"))
            .unwrap_or_default();
        if relationship_id.is_empty() {
            continue;
        }
        let id_lower = shape
            .attribute(None, "id")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if is_watermark_shape(shape, &id_lower) {
            continue;
        }

        let resolved = resolve_image_data(relationship_id, relationships, media);
        let style = parse_style_attr(shape.attribute(None, "style"));
        let mut width = css_length_to_px(style.get("width").map(String::as_str));
        let mut height = css_length_to_px(style.get("height").map(String::as_str));
        if let Some(group) = group {
            width = group_length_to_px(style.get("width").map(String::as_str), group.scale_x);
            height = group_length_to_px(style.get("height").map(String::as_str), group.scale_y);
        }
        if width.is_none() || height.is_none() {
            if let Some((intrinsic_width, intrinsic_height)) = image_src_size(
                resolved.src.as_deref(),
                budget.as_deref_mut(),
            ) && intrinsic_width > 0.0
                && intrinsic_height > 0.0
            {
                match (width, height) {
                    (None, None) => {
                        width = Some(intrinsic_width);
                        height = Some(intrinsic_height);
                    }
                    (None, Some(value)) => width = Some(value * intrinsic_width / intrinsic_height),
                    (Some(value), None) => {
                        height = Some(value * intrinsic_height / intrinsic_width)
                    }
                    (Some(_), Some(_)) => {}
                }
            }
        }
        let group_style = group.map(|group| parse_style_attr(group.root.attribute(None, "style")));
        let placement_style = group_style.as_ref().unwrap_or(&style);
        let positioned = matches!(
            placement_style.get("position").map(String::as_str),
            Some("absolute" | "relative")
        );
        let wrap_type = group
            .map_or(shape, |group| group.root)
            .child_elements()
            .find(|child| child.local_name() == "wrap")
            .and_then(|wrap| wrap.attribute(None, "type"));
        let mut image = placeholder_image(relationship_id);
        image.size = ImageSize {
            width: width.and_then(pixels_to_emu).unwrap_or(0.0),
            height: height.and_then(pixels_to_emu).unwrap_or(0.0),
        };
        image.wrap = blank_wrap(if !positioned {
            "inline"
        } else {
            match wrap_type {
                Some("topAndBottom") => "topAndBottom",
                Some("none") => "inFront",
                Some("tight") => "tight",
                Some("through") => "through",
                None if group.is_some() => "inFront",
                _ => "square",
            }
        });
        image.src = resolved.src;
        image.mime_type = resolved.mime_type;
        image.filename = resolved.filename;
        image.title = image_data
            .attribute(Some("o"), "title")
            .filter(|value| !value.is_empty())
            .map(str::to_owned);
        image.alt = shape
            .attribute(None, "alt")
            .or_else(|| shape.attribute(Some("o"), "alt"))
            .filter(|value| !value.is_empty())
            .map(|value| truncate_utf8(value, 4_096).to_owned());
        image.horizontal_rule = (!positioned
            && group.is_none()
            && matches!(
                bound
                    .iter()
                    .find(|(candidate, _)| std::ptr::eq(*candidate, shape))
                    .and_then(|(_, bindings)| office_attribute(shape, bindings, "hr")),
                Some("t" | "true" | "1")
            ))
        .then_some(true);

        if positioned {
            let anchor_left = css_length_to_px(style.get("margin-left").map(String::as_str))
                .and_then(pixels_to_emu);
            let anchor_top = css_length_to_px(style.get("margin-top").map(String::as_str))
                .and_then(pixels_to_emu);
            let mut left = anchor_left.or_else(|| {
                css_length_to_px(style.get("left").map(String::as_str)).and_then(pixels_to_emu)
            });
            let mut top = anchor_top.or_else(|| {
                css_length_to_px(style.get("top").map(String::as_str)).and_then(pixels_to_emu)
            });
            if let Some(group) = group {
                left = pixels_to_emu(
                    group.offset_x
                        + group_length_to_px(
                            style
                                .get("left")
                                .or_else(|| style.get("margin-left"))
                                .map(String::as_str),
                            group.scale_x,
                        )
                        .unwrap_or(0.0),
                );
                top = pixels_to_emu(
                    group.offset_y
                        + group_length_to_px(
                            style
                                .get("top")
                                .or_else(|| style.get("margin-top"))
                                .map(String::as_str),
                            group.scale_y,
                        )
                        .unwrap_or(0.0),
                );
            }
            let z_index = placement_style
                .get("z-index")
                .or_else(|| style.get("z-index"))
                .and_then(|value| js_number(value))
                .filter(safe_number);
            let behind_doc = z_index.map(|value| value < 0.0);
            if behind_doc == Some(true) && matches!(wrap_type, None | Some("none")) {
                image.wrap = blank_wrap("behind");
            }
            image.position = Some(ImagePosition {
                use_simple_pos: None,
                simple_pos: None,
                relative_height: z_index.map(|value| value.max(0.0)),
                behind_doc,
                hidden: (matches!(style.get("visibility").map(String::as_str), Some("hidden"))
                    || matches!(
                        placement_style.get("visibility").map(String::as_str),
                        Some("hidden")
                    ))
                .then_some(true)
                .or_else(|| {
                    (matches!(style.get("mso-hide").map(String::as_str), Some("all"))
                        || matches!(
                            placement_style.get("mso-hide").map(String::as_str),
                            Some("all")
                        ))
                    .then_some(true)
                }),
                locked: None,
                horizontal: PositionAxis {
                    relative_to: vml_horizontal_relative_to(
                        placement_style
                            .get("mso-position-horizontal-relative")
                            .map(String::as_str),
                    )
                    .to_owned(),
                    alignment: None,
                    pos_offset: if group.is_some() { left } else { anchor_left },
                    offset: left,
                },
                vertical: PositionAxis {
                    relative_to: vml_vertical_relative_to(
                        placement_style
                            .get("mso-position-vertical-relative")
                            .map(String::as_str),
                    )
                    .to_owned(),
                    alignment: None,
                    pos_offset: if group.is_some() { top } else { anchor_top },
                    offset: top,
                },
            });
        }

        let rotation = style
            .get("rotation")
            .and_then(|value| js_number(value))
            .filter(safe_number);
        let flip = style
            .get("flip")
            .map(|value| value.to_ascii_lowercase())
            .unwrap_or_default();
        if rotation.is_some() || flip.contains('x') || flip.contains('y') {
            image.transform = Some(Transform2D {
                rotation,
                flip_h: flip.contains('x').then_some(true),
                flip_v: flip.contains('y').then_some(true),
            });
        }

        let crop = ImageCrop {
            left: vml_fraction(image_data.attribute(None, "cropleft")),
            top: vml_fraction(image_data.attribute(None, "croptop")),
            right: vml_fraction(image_data.attribute(None, "cropright")),
            bottom: vml_fraction(image_data.attribute(None, "cropbottom")),
        };
        if crop.left.is_some()
            || crop.top.is_some()
            || crop.right.is_some()
            || crop.bottom.is_some()
        {
            image.crop = Some(crop);
        }

        let stroke_enabled = shape.attribute(None, "stroked");
        if !matches!(stroke_enabled, Some("f" | "false" | "0")) {
            let stroke_color = shape.attribute(None, "strokecolor");
            let stroke_width =
                css_length_to_px(shape.attribute(None, "strokeweight")).and_then(pixels_to_emu);
            if stroke_color.is_some() || stroke_width.is_some() {
                image.outline = Some(ShapeOutline {
                    width: stroke_width,
                    color: stroke_color.map(|value| ColorValue {
                        rgb: Some(value.trim_start_matches('#').to_owned()),
                        ..ColorValue::default()
                    }),
                    ..ShapeOutline::default()
                });
            }
        }

        let gain = image_data
            .attribute(None, "gain")
            .and_then(parse_javascript_float_prefix);
        let blacklevel = image_data
            .attribute(None, "blacklevel")
            .and_then(parse_javascript_float_prefix);
        if gain.is_some() || blacklevel.is_some() {
            image.effects = Some(ImageEffects {
                brightness: blacklevel,
                contrast: gain,
                saturation: None,
                ordered: Some(vec![ImageEffect {
                    kind: Some("brightnessContrast".to_owned()),
                    amount: blacklevel,
                    threshold: gain,
                    colors: None,
                    raw_name: None,
                }]),
            });
        }
        images.push(image);
        if images.len() >= limit {
            break;
        }
    }
    images
}

#[derive(Clone)]
struct VmlGroupFrame {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    origin_x: f64,
    origin_y: f64,
    coord_width: f64,
    coord_height: f64,
    outer_style: VmlStyle,
}

struct VmlTextBoxParts<'a> {
    shape: &'a XmlElement,
    textbox: &'a XmlElement,
    group: Option<VmlGroupFrame>,
    group_element: Option<&'a XmlElement>,
}

fn vml_text_box_parts(picture: &XmlElement) -> Option<VmlTextBoxParts<'_>> {
    let mut found = None;
    find_vml_text_box(picture, None, None, 0, &mut found);
    found
}

fn find_vml_text_box<'a>(
    element: &'a XmlElement,
    group: Option<&VmlGroupFrame>,
    outer_group: Option<&'a XmlElement>,
    depth: usize,
    found: &mut Option<VmlTextBoxParts<'a>>,
) {
    if found.is_some() || depth > MAX_VML_DEPTH {
        return;
    }
    for child in element.child_elements() {
        if found.is_some() {
            return;
        }
        if child.name == "v:group" {
            let frame = vml_group_frame(child, group);
            find_vml_text_box(
                child,
                frame.as_ref().or(group),
                outer_group.or(Some(child)),
                depth + 1,
                found,
            );
        } else if matches!(
            child.name.as_str(),
            "v:shape" | "v:rect" | "v:roundrect" | "v:oval"
        ) {
            let textbox = child
                .child_elements()
                .find(|child| child.local_name() == "textbox")
                .filter(|textbox| textbox.child_by_full_name("w:txbxContent").is_some());
            if let Some(textbox) = textbox {
                *found = Some(VmlTextBoxParts {
                    shape: child,
                    textbox,
                    group: group.cloned(),
                    group_element: outer_group,
                });
            } else {
                find_vml_text_box(child, group, outer_group, depth + 1, found);
            }
        } else {
            find_vml_text_box(child, group, outer_group, depth + 1, found);
        }
    }
}

fn coord_pair(raw: Option<&str>) -> Option<(f64, f64)> {
    let mut parts = raw?
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|part| !part.is_empty())
        .filter_map(parse_javascript_float_prefix);
    Some((parts.next()?, parts.next()?))
}

fn vml_group_frame(group: &XmlElement, parent: Option<&VmlGroupFrame>) -> Option<VmlGroupFrame> {
    let style = parse_style_attr(group.attribute(None, "style"));
    let (origin_x, origin_y) =
        coord_pair(group.attribute(None, "coordorigin")).unwrap_or((0.0, 0.0));
    let (coord_width, coord_height) =
        coord_pair(group.attribute(None, "coordsize")).unwrap_or((1000.0, 1000.0));
    if coord_width == 0.0 || coord_height == 0.0 {
        return None;
    }
    let raw = |key: &str| {
        style
            .get(key)
            .and_then(|value| parse_javascript_float_prefix(value))
    };
    let css = |key: &str| css_length_to_px(style.get(key).map(String::as_str));
    let (x, width, y, height) = match parent {
        Some(parent) => {
            let left = raw("margin-left")
                .or_else(|| raw("left"))
                .unwrap_or(parent.origin_x);
            let top = raw("margin-top")
                .or_else(|| raw("top"))
                .unwrap_or(parent.origin_y);
            let width = raw("width").unwrap_or(parent.coord_width);
            let height = raw("height").unwrap_or(parent.coord_height);
            (
                parent.x + (left - parent.origin_x) * parent.width / parent.coord_width,
                width * parent.width / parent.coord_width,
                parent.y + (top - parent.origin_y) * parent.height / parent.coord_height,
                height * parent.height / parent.coord_height,
            )
        }
        None => (
            css("margin-left").or_else(|| css("left")).unwrap_or(0.0),
            css("width").unwrap_or(0.0),
            css("margin-top").or_else(|| css("top")).unwrap_or(0.0),
            css("height").unwrap_or(0.0),
        ),
    };
    Some(VmlGroupFrame {
        x,
        y,
        width,
        height,
        origin_x,
        origin_y,
        coord_width,
        coord_height,
        outer_style: parent
            .map(|parent| parent.outer_style.clone())
            .unwrap_or(style),
    })
}

fn vml_horizontal_alignment(raw: Option<&str>) -> Option<&'static str> {
    match raw {
        Some("left") => Some("left"),
        Some("center") => Some("center"),
        Some("right") => Some("right"),
        Some("inside") => Some("inside"),
        Some("outside") => Some("outside"),
        _ => None,
    }
}

fn vml_vertical_alignment(raw: Option<&str>) -> Option<&'static str> {
    match raw {
        Some("top") => Some("top"),
        Some("middle" | "center") => Some("center"),
        Some("bottom") => Some("bottom"),
        Some("inside") => Some("inside"),
        Some("outside") => Some("outside"),
        _ => None,
    }
}

pub fn vml_text_box_content_element(picture: &XmlElement) -> Option<&XmlElement> {
    vml_text_box_parts(picture)?
        .textbox
        .child_by_full_name("w:txbxContent")
}

pub fn parse_vml_text_box(picture: &XmlElement) -> Option<TextBox> {
    let parts = vml_text_box_parts(picture)?;
    let shape = parts.shape;
    let textbox = parts.textbox;
    let group = parts.group.as_ref();
    let style = parse_style_attr(shape.attribute(None, "style"));
    let outer_style = group.map(|group| &group.outer_style);
    let effective = |key: &str| {
        outer_style
            .and_then(|outer| outer.get(key))
            .or_else(|| style.get(key))
            .map(String::as_str)
    };
    let mut size = ImageSize {
        width: css_length_to_px(style.get("width").map(String::as_str))
            .and_then(pixels_to_emu)
            .unwrap_or(0.0),
        height: css_length_to_px(style.get("height").map(String::as_str))
            .and_then(pixels_to_emu)
            .unwrap_or(0.0),
    };
    let mut grouped_left = None;
    let mut grouped_top = None;
    if let Some(frame) = group {
        let raw = |key: &str| {
            style
                .get(key)
                .and_then(|value| parse_javascript_float_prefix(value))
        };
        if let Some(width) = raw("width") {
            size.width =
                pixels_to_emu(width * frame.width / frame.coord_width).unwrap_or(size.width);
        }
        if let Some(height) = raw("height") {
            size.height =
                pixels_to_emu(height * frame.height / frame.coord_height).unwrap_or(size.height);
        }
        let left = raw("left")
            .or_else(|| raw("margin-left"))
            .unwrap_or(frame.origin_x);
        let top = raw("top")
            .or_else(|| raw("margin-top"))
            .unwrap_or(frame.origin_y);
        grouped_left =
            pixels_to_emu(frame.x + (left - frame.origin_x) * frame.width / frame.coord_width);
        grouped_top =
            pixels_to_emu(frame.y + (top - frame.origin_y) * frame.height / frame.coord_height);
    }
    if matches!(effective("visibility"), Some("hidden")) {
        return None;
    }
    // A grouped box floats only when its outermost group does: a child's own
    // `position` places it inside the group, not in the paragraph.
    let placement = outer_style.unwrap_or(&style);
    let positioned = matches!(
        placement.get("position").map(String::as_str),
        Some("absolute" | "relative")
    );
    let z_index = effective("z-index").and_then(js_number).filter(safe_number);
    let horizontal_alignment = vml_horizontal_alignment(effective("mso-position-horizontal"));
    let vertical_alignment = vml_vertical_alignment(effective("mso-position-vertical"));
    let position = positioned.then(|| {
        let anchor_left = grouped_left.or_else(|| {
            css_length_to_px(style.get("margin-left").map(String::as_str)).and_then(pixels_to_emu)
        });
        let anchor_top = grouped_top.or_else(|| {
            css_length_to_px(style.get("margin-top").map(String::as_str)).and_then(pixels_to_emu)
        });
        let left = anchor_left.or_else(|| {
            css_length_to_px(style.get("left").map(String::as_str)).and_then(pixels_to_emu)
        });
        let top = anchor_top.or_else(|| {
            css_length_to_px(style.get("top").map(String::as_str)).and_then(pixels_to_emu)
        });
        ImagePosition {
            use_simple_pos: None,
            simple_pos: None,
            relative_height: z_index,
            behind_doc: z_index.map(|value| value < 0.0),
            hidden: None,
            locked: None,
            horizontal: PositionAxis {
                relative_to: vml_horizontal_relative_to(effective(
                    "mso-position-horizontal-relative",
                ))
                .to_owned(),
                alignment: horizontal_alignment.map(str::to_owned),
                pos_offset: if horizontal_alignment.is_some() {
                    None
                } else {
                    anchor_left
                },
                offset: if horizontal_alignment.is_some() {
                    None
                } else {
                    left
                },
            },
            vertical: PositionAxis {
                relative_to: vml_vertical_relative_to(effective("mso-position-vertical-relative"))
                    .to_owned(),
                alignment: vertical_alignment.map(str::to_owned),
                pos_offset: if vertical_alignment.is_some() {
                    None
                } else {
                    anchor_top
                },
                offset: if vertical_alignment.is_some() {
                    None
                } else {
                    top
                },
            },
        }
    });
    let wrap = positioned.then(|| {
        let wrap_type = shape
            .child_elements()
            .find(|child| child.local_name() == "wrap")
            .or_else(|| {
                parts.group_element.and_then(|group| {
                    group
                        .child_elements()
                        .find(|child| child.local_name() == "wrap")
                })
            })
            .and_then(|wrap| wrap.attribute(None, "type"));
        // A floating VML shape without a wrap type does not wrap text.
        let mut wrap = blank_wrap(match wrap_type {
            Some("topAndBottom") => "topAndBottom",
            Some("tight") => "tight",
            Some("through") => "through",
            None | Some("none") if z_index.is_some_and(|value| value < 0.0) => "behind",
            None | Some("none") => "inFront",
            _ => "square",
        });
        wrap.dist_t = css_length_to_px(style.get("mso-wrap-distance-top").map(String::as_str))
            .and_then(pixels_to_emu);
        wrap.dist_b = css_length_to_px(style.get("mso-wrap-distance-bottom").map(String::as_str))
            .and_then(pixels_to_emu);
        wrap.dist_l = css_length_to_px(style.get("mso-wrap-distance-left").map(String::as_str))
            .and_then(pixels_to_emu);
        wrap.dist_r = css_length_to_px(style.get("mso-wrap-distance-right").map(String::as_str))
            .and_then(pixels_to_emu);
        wrap
    });
    let child = |name: &str| {
        shape
            .child_elements()
            .find(|child| child.local_name() == name)
    };
    let fill_element = child("fill");
    let stroke_element = child("stroke");
    let off = |value: Option<&str>| matches!(value, Some("f" | "false" | "0"));
    let fill = if off(shape.attribute(None, "filled"))
        || off(fill_element.and_then(|fill| fill.attribute(None, "on")))
    {
        Some(ShapeFill::named("none"))
    } else {
        let color = vml_color_value(
            fill_element
                .and_then(|fill| fill.attribute(None, "color"))
                .or_else(|| shape.attribute(None, "fillcolor")),
        )
        .unwrap_or_else(|| ColorValue {
            rgb: Some("FFFFFF".to_owned()),
            ..ColorValue::default()
        });
        Some(ShapeFill {
            fill_type: "solid".to_owned(),
            color: Some(color),
            gradient: None,
            pattern: None,
        })
    };
    let outline = if off(shape.attribute(None, "stroked"))
        || off(stroke_element.and_then(|stroke| stroke.attribute(None, "on")))
    {
        None
    } else {
        let color = vml_color_value(
            stroke_element
                .and_then(|stroke| stroke.attribute(None, "color"))
                .or_else(|| shape.attribute(None, "strokecolor")),
        )
        .unwrap_or_else(|| ColorValue {
            rgb: Some("000000".to_owned()),
            ..ColorValue::default()
        });
        let width = vml_length_to_px(
            stroke_element
                .and_then(|stroke| stroke.attribute(None, "weight"))
                .or_else(|| shape.attribute(None, "strokeweight"))
                .or(Some("0.75pt")),
        )
        .and_then(pixels_to_emu);
        Some(ShapeOutline {
            width,
            color: Some(color),
            ..ShapeOutline::default()
        })
    };
    let margins = vml_text_box_margins(textbox);
    let anchor = match style.get("v-text-anchor").map(String::as_str) {
        Some("top") => Some("top"),
        Some("middle") => Some("middle"),
        Some("bottom") => Some("bottom"),
        _ => None,
    };
    let rotation = style
        .get("rotation")
        .and_then(|value| js_number(value))
        .filter(safe_number);
    let body_properties = (anchor.is_some() || rotation.is_some()).then(|| TextBoxBodyProperties {
        anchor: anchor.map(str::to_owned),
        rotation,
        margins: Some(margins.clone()),
        ..TextBoxBodyProperties::default()
    });
    Some(TextBox {
        content_type: "textBox".to_owned(),
        id: shape
            .attribute(Some("o"), "spid")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        name: shape
            .attribute(None, "id")
            .filter(|value| !value.is_empty())
            .map(str::to_owned),
        size,
        position,
        wrap,
        fill,
        outline,
        content: Vec::new(),
        margins: Some(margins),
        body_properties,
    })
}

fn vml_text_box_margins(textbox: &XmlElement) -> ImagePadding {
    let inset = textbox.attribute(None, "inset").unwrap_or_default();
    let mut parts = inset.split(',');
    let component = |parts: &mut std::str::Split<'_, char>, horizontal: bool| {
        let default = if horizontal { 91_440.0 } else { 45_720.0 };
        parts
            .next()
            .and_then(|part| {
                let part = part.trim();
                (!part.is_empty())
                    .then(|| css_length_to_px(Some(part)).and_then(pixels_to_emu))
                    .flatten()
            })
            .unwrap_or(default)
    };
    ImagePadding {
        left: Some(component(&mut parts, true)),
        top: Some(component(&mut parts, false)),
        right: Some(component(&mut parts, true)),
        bottom: Some(component(&mut parts, false)),
    }
}

fn vml_color_value(raw: Option<&str>) -> Option<ColorValue> {
    let value = raw?.split_whitespace().next()?;
    let hex = value.strip_prefix('#').unwrap_or(value);
    if matches!(hex.len(), 3 | 6) && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let rgb = if hex.len() == 3 {
            hex.chars().flat_map(|ch| [ch, ch]).collect()
        } else {
            hex.to_owned()
        };
        return Some(ColorValue {
            rgb: Some(rgb),
            ..ColorValue::default()
        });
    }
    let rgb = match value.to_ascii_lowercase().as_str() {
        "black" => "000000",
        "silver" => "C0C0C0",
        "gray" => "808080",
        "white" => "FFFFFF",
        "maroon" => "800000",
        "red" => "FF0000",
        "purple" => "800080",
        "fuchsia" => "FF00FF",
        "green" => "008000",
        "lime" => "00FF00",
        "olive" => "808000",
        "yellow" => "FFFF00",
        "navy" => "000080",
        "blue" => "0000FF",
        "teal" => "008080",
        "aqua" => "00FFFF",
        _ => return None,
    };
    Some(ColorValue {
        rgb: Some(rgb.to_owned()),
        ..ColorValue::default()
    })
}

pub fn extract_watermark(
    header_root: Option<&XmlElement>,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
) -> Option<Watermark> {
    let root = header_root?;
    let mut shapes = Vec::new();
    collect_named(root, "v:shape", 0, &mut shapes, MAX_VML_SHAPES);
    for shape in shapes {
        let id_lower = shape
            .attribute(None, "id")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let text_path = shape
            .child_elements()
            .find(|child| child.local_name() == "textpath");
        let image_data = direct_image_data(shape);
        if !is_watermark_shape(shape, &id_lower) && text_path.is_none() {
            continue;
        }
        let style = parse_style_attr(shape.attribute(None, "style"));
        let rotation = style
            .get("rotation")
            .and_then(|value| parse_javascript_float_prefix(value))
            .unwrap_or(0.0);
        let diagonal = rotation.abs() > 5.0;
        if let Some(text_path) = text_path {
            let text = truncate_utf8(
                text_path.attribute(None, "string").unwrap_or_default(),
                32_767,
            )
            .to_owned();
            let text_style = parse_style_attr(text_path.attribute(None, "style"));
            let raw_font = text_style
                .get("font-family")
                .map(String::as_str)
                .unwrap_or("Calibri");
            let font = sanitize_font(raw_font);
            let fill = shape
                .child_elements()
                .find(|child| child.local_name() == "fill");
            let semitransparent = fill
                .and_then(|element| element.attribute(None, "opacity"))
                .and_then(parse_javascript_float_prefix)
                .is_some_and(|value| value < 1.0);
            return Some(Watermark::Text {
                text,
                font,
                color: normalize_color(shape.attribute(None, "fillcolor")),
                semitransparent,
                layout: if diagonal { "diagonal" } else { "horizontal" }.to_owned(),
                font_size: None,
            });
        }
        if let Some(image_data) = image_data {
            let relationship_id = image_data
                .attribute(Some("r"), "id")
                .or_else(|| image_data.attribute(Some("r"), "embed"))
                .or_else(|| image_data.attribute(None, "id"))
                .unwrap_or_default();
            let resolved = resolve_watermark_image(relationship_id, relationships, media);
            let washout = image_data.attribute(None, "gain").is_some()
                || image_data.attribute(None, "blacklevel").is_some();
            let width =
                vml_length_to_px(style.get("width").map(String::as_str)).and_then(pixels_to_emu);
            let height =
                vml_length_to_px(style.get("height").map(String::as_str)).and_then(pixels_to_emu);
            return Some(Watermark::Picture {
                relationship_id: (!relationship_id.is_empty()).then(|| relationship_id.to_owned()),
                media_path: resolved.media_path,
                content_type: resolved.content_type,
                data_url: resolved.data_url,
                scale: 1.0,
                washout,
                width_emu: width,
                height_emu: height,
            });
        }
    }
    None
}

/// The shape box of the text watermark [`extract_watermark`] reads, when its style sizes it.
pub fn extract_watermark_box(header_root: &XmlElement) -> Option<WatermarkBox> {
    let mut shapes = Vec::new();
    collect_named(header_root, "v:shape", 0, &mut shapes, MAX_VML_SHAPES);
    let shape = shapes.into_iter().find(|shape| {
        let id_lower = shape
            .attribute(None, "id")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let text_path = shape
            .child_elements()
            .any(|child| child.local_name() == "textpath");
        text_path || (is_watermark_shape(shape, &id_lower) && direct_image_data(shape).is_some())
    })?;
    shape
        .child_elements()
        .find(|child| child.local_name() == "textpath")?;
    let style = parse_style_attr(shape.attribute(None, "style"));
    let length = |key: &str| {
        vml_length_to_px(style.get(key).map(String::as_str))
            .map(|px| px * 0.75)
            .filter(|pt| *pt > 0.0)
    };
    let value = |key: &str| style.get(key).cloned();
    Some(WatermarkBox {
        width_pt: length("width")?,
        height_pt: length("height")?,
        rotation: style
            .get("rotation")
            .and_then(|value| parse_javascript_float_prefix(value))
            .unwrap_or(0.0),
        horizontal: value("mso-position-horizontal"),
        horizontal_relative: value("mso-position-horizontal-relative"),
        vertical: value("mso-position-vertical"),
        vertical_relative: value("mso-position-vertical-relative"),
    })
}

#[derive(Default)]
struct ResolvedWatermarkImage {
    data_url: Option<String>,
    media_path: Option<String>,
    content_type: Option<String>,
}

fn resolve_watermark_image(
    relationship_id: &str,
    relationships: Option<&RelationshipMap>,
    media: Option<&MediaMap>,
) -> ResolvedWatermarkImage {
    let Some(relationship) = relationships.and_then(|value| value.get(relationship_id)) else {
        return ResolvedWatermarkImage::default();
    };
    if relationship.target.is_empty() {
        return ResolvedWatermarkImage::default();
    }
    let target = &relationship.target;
    let filename = target.rsplit('/').next().unwrap_or(target);
    let trimmed = target.trim_start_matches('/');
    let candidates = [
        target.to_owned(),
        trimmed.to_owned(),
        format!("word/{trimmed}"),
        format!("word/media/{filename}"),
        format!("media/{filename}"),
    ];
    let Some(media) = media else {
        return ResolvedWatermarkImage::default();
    };
    for candidate in candidates {
        if let Some(file) = media
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(&candidate))
            .map(|(_, file)| file)
        {
            return ResolvedWatermarkImage {
                data_url: Some(if file.data_url.is_empty() {
                    file.base64.clone()
                } else {
                    file.data_url.clone()
                }),
                media_path: Some(file.path.clone()),
                content_type: Some(file.mime_type.clone()),
            };
        }
    }
    ResolvedWatermarkImage::default()
}

#[derive(Clone, Copy)]
struct VmlGroupTransform<'a> {
    root: &'a XmlElement,
    scale_x: f64,
    scale_y: f64,
    offset_x: f64,
    offset_y: f64,
}

fn vml_coordinate_pair(raw: Option<&str>, default: (f64, f64)) -> (f64, f64) {
    raw.and_then(|raw| {
        let mut values = raw
            .split(|character: char| character == ',' || character.is_whitespace())
            .filter(|value| !value.is_empty());
        let x = js_number(values.next()?).filter(safe_number)?;
        let y = js_number(values.next()?).filter(safe_number)?;
        values.next().is_none().then_some((x, y))
    })
    .unwrap_or(default)
}

fn group_length_to_px(raw: Option<&str>, scale: f64) -> Option<f64> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let coordinate = js_number(raw).or_else(|| {
        ["pt", "px", "in", "cm", "mm", "pc"]
            .into_iter()
            .find_map(|unit| {
                raw.strip_suffix(unit)
                    .filter(|value| !value.trim().is_empty())
                    .and_then(js_number)
            })
    })?;
    let pixels = coordinate * scale;
    safe_number(&pixels).then_some(pixels)
}

fn group_transform<'a>(
    element: &'a XmlElement,
    parent: Option<VmlGroupTransform<'a>>,
) -> VmlGroupTransform<'a> {
    let style = parse_style_attr(element.attribute(None, "style"));
    let (origin_x, origin_y) =
        vml_coordinate_pair(element.attribute(None, "coordorigin"), (0.0, 0.0));
    let (coord_width, coord_height) =
        vml_coordinate_pair(element.attribute(None, "coordsize"), (1000.0, 1000.0));
    let coord_width = if coord_width > 0.0 {
        coord_width
    } else {
        1000.0
    };
    let coord_height = if coord_height > 0.0 {
        coord_height
    } else {
        1000.0
    };
    let parent_scale_x = parent.map_or(1.0, |parent| parent.scale_x);
    let parent_scale_y = parent.map_or(1.0, |parent| parent.scale_y);
    let length = |raw, scale| {
        if parent.is_some() {
            group_length_to_px(raw, scale)
        } else {
            css_length_to_px(raw)
        }
    };
    let width = length(style.get("width").map(String::as_str), parent_scale_x)
        .unwrap_or(coord_width * parent_scale_x);
    let height = length(style.get("height").map(String::as_str), parent_scale_y)
        .unwrap_or(coord_height * parent_scale_y);
    let offset = |coordinate, margin| {
        if parent.is_some() {
            style.get(coordinate).or_else(|| style.get(margin))
        } else {
            style.get(margin).or_else(|| style.get(coordinate))
        }
        .map(String::as_str)
    };
    let left = length(offset("left", "margin-left"), parent_scale_x).unwrap_or(0.0);
    let top = length(offset("top", "margin-top"), parent_scale_y).unwrap_or(0.0);
    let scale_x = width / coord_width;
    let scale_y = height / coord_height;
    VmlGroupTransform {
        root: parent.map_or(element, |parent| parent.root),
        scale_x,
        scale_y,
        offset_x: parent.map_or(0.0, |parent| parent.offset_x) + left - origin_x * scale_x,
        offset_y: parent.map_or(0.0, |parent| parent.offset_y) + top - origin_y * scale_y,
    }
}

fn collect_vml_shapes<'a>(
    element: &'a XmlElement,
    group: Option<VmlGroupTransform<'a>>,
    text_boxes: bool,
    depth: usize,
    output: &mut Vec<(&'a XmlElement, Option<VmlGroupTransform<'a>>)>,
) {
    let text_box = matches!(element.name.as_str(), "v:textbox" | "w:txbxContent");
    if depth > MAX_VML_DEPTH || output.len() >= MAX_VML_SHAPES || (text_box && !text_boxes) {
        return;
    }
    let group = if element.name == "v:group" {
        Some(group_transform(element, group))
    } else if text_box {
        None
    } else {
        group
    };
    if matches!(
        element.name.as_str(),
        "v:shape" | "v:rect" | "v:roundrect" | "v:oval"
    ) {
        output.push((element, group));
    }
    let mut children: Vec<_> = element
        .child_elements()
        .map(|child| {
            let z_index = if element.name == "v:group" {
                parse_style_attr(child.attribute(None, "style"))
                    .get("z-index")
                    .and_then(|value| js_number(value))
                    .filter(safe_number)
                    .unwrap_or(0.0)
            } else {
                0.0
            };
            (z_index, child)
        })
        .collect();
    if element.name == "v:group" {
        children.sort_by(|(left, _), (right, _)| {
            left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    for (_, child) in children {
        collect_vml_shapes(child, group, text_boxes, depth + 1, output);
        if output.len() >= MAX_VML_SHAPES {
            break;
        }
    }
}

fn collect_named<'a>(
    element: &'a XmlElement,
    name: &str,
    depth: usize,
    output: &mut Vec<&'a XmlElement>,
    max: usize,
) {
    if depth > MAX_VML_DEPTH || output.len() >= max {
        return;
    }
    if element.name == name {
        output.push(element);
    }
    for child in element.child_elements() {
        collect_named(child, name, depth + 1, output, max);
    }
}

fn direct_image_data(shape: &XmlElement) -> Option<&XmlElement> {
    shape
        .child_elements()
        .find(|child| child.local_name() == "imagedata")
}

pub(crate) fn css_length_to_px(raw: Option<&str>) -> Option<f64> {
    parse_length(raw, false)
}

fn vml_length_to_px(raw: Option<&str>) -> Option<f64> {
    parse_length(raw, true)
}

fn parse_length(raw: Option<&str>, default_points: bool) -> Option<f64> {
    let value = raw?.trim();
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let split = value
        .find(|character: char| character.is_ascii_alphabetic())
        .unwrap_or(value.len());
    let number = &value[..split];
    let unit = &value[split..];
    if number.is_empty()
        || !number
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'.'))
    {
        return None;
    }
    let number = number.parse::<f64>().ok()?;
    if !number.is_finite() {
        return None;
    }
    let pixels = match unit {
        "pt" => number / 72.0 * 96.0,
        "in" => number * 96.0,
        "cm" => number / 2.54 * 96.0,
        "mm" => number / 25.4 * 96.0,
        "pc" if !default_points => number / 6.0 * 96.0,
        "px" => number,
        "" if default_points => number * 96.0 / 72.0,
        "" => number,
        _ => return None,
    };
    safe_number(&pixels).then_some(pixels)
}

fn vml_fraction(raw: Option<&str>) -> Option<f64> {
    let raw = raw?;
    if raw.is_empty() {
        return None;
    }
    let value = raw.trim();
    let fixed = value.ends_with('f') || value.ends_with('F');
    let stripped = if fixed {
        &value[..value.len() - 1]
    } else {
        value
    };
    let parsed = parse_javascript_float_prefix(stripped)?;
    Some((if fixed { parsed / 65_536.0 } else { parsed }).clamp(0.0, 1.0))
}

/// Whether `shape`'s style positions it from the page or margin.
pub(crate) fn placed_off_the_text(shape: &XmlElement) -> bool {
    style_placed_off_the_text(shape.attribute(None, "style"))
}

pub(crate) fn style_placed_off_the_text(style: Option<&str>) -> bool {
    let Some(style) = style else { return false };
    let mut position = None;
    let mut vertical = None;
    for declaration in truncate_utf8(style, MAX_STYLE_BYTES)
        .split(';')
        .take(MAX_STYLE_DECLARATIONS)
    {
        let Some((key, value)) = declaration.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = truncate_utf8(value.trim(), MAX_STYLE_VALUE_BYTES);
        if key.eq_ignore_ascii_case("position") {
            position = Some(value);
        } else if key.eq_ignore_ascii_case("mso-position-vertical-relative") {
            vertical = Some(value);
        }
    }
    matches!(position, Some("absolute" | "relative"))
        && matches!(vml_vertical_relative_to(vertical), "page" | "margin")
}

fn vml_horizontal_relative_to(raw: Option<&str>) -> &'static str {
    match raw {
        Some("page") => "page",
        Some("margin") => "margin",
        Some("text" | "character") => "character",
        _ => "column",
    }
}

fn vml_vertical_relative_to(raw: Option<&str>) -> &'static str {
    match raw {
        Some("page") => "page",
        Some("margin") => "margin",
        Some("line") => "line",
        _ => "paragraph",
    }
}

fn image_src_size(
    source: Option<&str>,
    budget: Option<&mut ParseBudget<'_>>,
) -> Option<(f64, f64)> {
    match (budget, source.and_then(media_token_index)) {
        (Some(budget), Some(index)) if budget.media_table().is_some() => {
            if let Some(size) = budget.picture_sizes.get(&index) {
                return *size;
            }
            let size = intrinsic_size_px(image_src_bytes(source, Some(&mut *budget)).as_deref());
            budget.picture_sizes.insert(index, size);
            size
        }
        (budget, _) => intrinsic_size_px(image_src_bytes(source, budget).as_deref()),
    }
}

fn image_src_bytes(source: Option<&str>, budget: Option<&mut ParseBudget<'_>>) -> Option<Vec<u8>> {
    let index = source.and_then(media_token_index);
    if let (Some(budget), Some(index)) = (budget, index)
        && let Some(table) = budget.media_table()
    {
        return match table.bytes(index) {
            Ok(bytes) => Some(bytes.into_owned()),
            Err(error) => {
                budget.fail_media_read(error);
                None
            }
        };
    }
    bytes_from_image_src(source)
}

fn bytes_from_image_src(source: Option<&str>) -> Option<Vec<u8>> {
    let source = source?;
    let encoded = if let Some(source) = source.strip_prefix("data:") {
        source.split_once(',')?.1
    } else if !source.contains(':')
        && source
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
    {
        source
    } else {
        return None;
    };
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
}

fn intrinsic_size_px(bytes: Option<&[u8]>) -> Option<(f64, f64)> {
    let bytes = bytes?;
    if bytes.len() < 24 {
        return None;
    }
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
        let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
        return Some((width as f64, height as f64));
    }
    if bytes.starts_with(b"GIF") {
        let width = u16::from_le_bytes(bytes[6..8].try_into().ok()?);
        let height = u16::from_le_bytes(bytes[8..10].try_into().ok()?);
        return Some((width as f64, height as f64));
    }
    if bytes.starts_with(b"BM") && bytes.len() >= 26 {
        let width = i32::from_le_bytes(bytes[18..22].try_into().ok()?);
        let height = i32::from_le_bytes(bytes[22..26].try_into().ok()?).unsigned_abs();
        return Some((width as f64, height as f64));
    }
    if bytes.starts_with(&[0xff, 0xd8]) {
        let mut offset = 2;
        while offset + 9 < bytes.len() {
            if bytes[offset] != 0xff {
                offset += 1;
                continue;
            }
            let marker = bytes[offset + 1];
            if (0xc0..=0xcf).contains(&marker) && !matches!(marker, 0xc4 | 0xc8 | 0xcc) {
                let height = u16::from_be_bytes([bytes[offset + 5], bytes[offset + 6]]);
                let width = u16::from_be_bytes([bytes[offset + 7], bytes[offset + 8]]);
                return Some((width as f64, height as f64));
            }
            let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
            if length < 2 {
                break;
            }
            offset = offset.saturating_add(2 + length);
        }
    }
    None
}

fn normalize_color(raw: Option<&str>) -> String {
    let Some(raw) = raw else {
        return "#C0C0C0".to_owned();
    };
    let value = raw.trim();
    let hex = value.strip_prefix('#').unwrap_or(value);
    if matches!(hex.len(), 3 | 6) && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return if value.starts_with('#') {
            value.to_owned()
        } else if hex.len() == 6 {
            format!("#{hex}")
        } else {
            "#C0C0C0".to_owned()
        };
    }
    let lower = value.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "black"
            | "white"
            | "silver"
            | "gray"
            | "red"
            | "maroon"
            | "yellow"
            | "olive"
            | "lime"
            | "green"
            | "aqua"
            | "teal"
            | "blue"
            | "navy"
            | "fuchsia"
            | "purple"
    ) {
        lower
    } else {
        "#C0C0C0".to_owned()
    }
}

fn sanitize_font(raw: &str) -> String {
    let without_quotes = raw
        .replace(['\"', '\''], "")
        .trim_start_matches("&quot;")
        .trim_end_matches("&quot;")
        .chars()
        .filter(|character| !character.is_ascii_control())
        .collect::<String>();
    let trimmed = truncate_utf8(without_quotes.trim(), 255);
    if trimmed.is_empty() {
        "Calibri".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_javascript_float_prefix(value: &str) -> Option<f64> {
    let value = value.trim_start();
    let bytes = value.as_bytes();
    let mut index = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let integer_start = index;
    while bytes.get(index).is_some_and(u8::is_ascii_digit) {
        index += 1;
    }
    let mut has_digits = index > integer_start;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let fraction_start = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        has_digits |= index > fraction_start;
    }
    if !has_digits {
        return None;
    }
    if matches!(bytes.get(index), Some(b'e' | b'E')) {
        let exponent = index;
        index += 1;
        if matches!(bytes.get(index), Some(b'+' | b'-')) {
            index += 1;
        }
        let digits = index;
        while bytes.get(index).is_some_and(u8::is_ascii_digit) {
            index += 1;
        }
        if index == digits {
            index = exponent;
        }
    }
    value[..index]
        .parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
}

fn js_number(value: &str) -> Option<f64> {
    let value = value.trim();
    if value.is_empty() {
        return Some(0.0);
    }
    value
        .parse::<f64>()
        .ok()
        .filter(|number| number.is_finite())
}

fn pixels_to_emu(pixels: f64) -> Option<f64> {
    let value = js_round(pixels * EMU_PER_PIXEL);
    safe_number(&value).then_some(value)
}

fn js_round(value: f64) -> f64 {
    (value + 0.5).floor()
}

fn safe_number(value: &f64) -> bool {
    value.is_finite() && value.abs() <= MAX_SAFE_EMU
}

fn blank_wrap(kind: &str) -> ImageWrap {
    ImageWrap {
        wrap_type: kind.to_owned(),
        wrap_text: None,
        dist_t: None,
        dist_b: None,
        dist_l: None,
        dist_r: None,
        polygon: None,
    }
}

fn truncate_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

