// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! PPTX display-list compiler.

mod chart;
mod display_list;
mod fmath;
mod geometry;
mod image_effects;
mod layout;

pub use display_list::*;
pub use image_effects::apply_image_effects;
pub use layout::*;

use exav_office_base::ooxml_drawingml::chart::{PlotRect, PlotTextAlign};
use crate::pptx_parse::ChartSpace;
use serde::Deserialize;
use std::collections::BTreeMap;

use crate::pptx_render::chart::{ChartFrame, chart_primitive};
use crate::pptx_render::layout::MAX_CHART_PRIMITIVES;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposedSlide {
    width_px: f32,
    height_px: f32,
    #[serde(default)]
    background: Option<Paint>,
    shapes: Vec<ComposedShape>,
}

#[derive(Debug, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
enum ComposedShape {
    Shape {
        #[serde(flatten)]
        base: ShapeBase,
        geometry: String,
        #[serde(default)]
        adjust_values: BTreeMap<String, f32>,
        #[serde(default)]
        fill: Option<Paint>,
        #[serde(default)]
        stroke: Option<ComposedStroke>,
        #[serde(default)]
        text: Option<ComposedText>,
    },
    Picture {
        #[serde(flatten)]
        base: ShapeBase,
        #[serde(default)]
        image_part_path: Option<String>,
        #[serde(default)]
        effects: Vec<ImageEffect>,
        #[serde(default)]
        crop: ImageCrop,
        #[serde(default)]
        path: Option<Vec<exav_office_base::ooxml_drawingml::GeometryPathCommand>>,
        #[serde(default)]
        stroke: Option<ComposedStroke>,
    },
    TablePlaceholder {
        #[serde(flatten)]
        base: ShapeBase,
    },
    #[serde(rename = "chart", alias = "chartPlaceholder")]
    Chart {
        #[serde(flatten)]
        base: ShapeBase,
        /// Absent for hosts that compose a chart frame without its part.
        #[serde(default)]
        chart: Option<Box<ChartSpace>>,
    },
    Unknown {
        #[serde(flatten)]
        base: ShapeBase,
    },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShapeBase {
    id: u32,
    name: String,
    rect: Rect,
    rotation_deg: f32,
    #[serde(default)]
    flip_h: bool,
    #[serde(default)]
    flip_v: bool,
}

#[derive(Debug, Deserialize)]
struct Rect {
    x: f32,
    y: f32,
    w: f32,
    h: f32,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposedStroke {
    color_hex: String,
    width_px: f32,
    #[serde(default)]
    dash: bool,
    #[serde(default)]
    join: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ComposedText {
    paragraphs: Vec<ComposedParagraph>,
    anchor: ComposedAnchor,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ComposedAnchor {
    T,
    Ctr,
    B,
}

#[derive(Debug, Deserialize)]
struct ComposedParagraph {
    #[serde(default)]
    align: Option<ComposedAlign>,
    level: u32,
    runs: Vec<ComposedRun>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
enum ComposedAlign {
    L,
    Ctr,
    R,
    Just,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ComposedRun {
    text: String,
    font_family: String,
    font_size_pt: f32,
    #[serde(default)]
    bold: bool,
    #[serde(default)]
    italic: bool,
    #[serde(default)]
    underline: bool,
    color_hex: String,
}

pub fn compile_json(slide_json: &str) -> Result<String, String> {
    let slide: ComposedSlide = serde_json::from_str(slide_json)
        .map_err(|error| format!("invalid composed slide: {error}"))?;
    serde_json::to_string(&compile(slide)?)
        .map_err(|error| format!("could not serialize display list: {error}"))
}

fn compile(slide: ComposedSlide) -> Result<SurfaceDisplayList, String> {
    if slide.shapes.len() > layout::MAX_RENDER_SHAPES {
        return Err("composed slide exceeds the shape limit".to_owned());
    }
    let mut primitives = Vec::with_capacity(slide.shapes.len() * 2);
    for shape in slide.shapes {
        match shape {
            ComposedShape::Shape {
                base,
                geometry,
                adjust_values,
                fill,
                stroke,
                text,
            } => {
                let transform = transform(&base);
                let (path, geometry_fallback) = geometry_path(
                    &geometry,
                    &adjust_values,
                    f64::from(base.rect.w) / f64::from(base.rect.h),
                );
                primitives.extend(
                    geometry::preset_primitives(Primitive::Shape {
                        clip: None,
                        even_odd: false,
                        object_id: base.id,
                        shape_id: None,
                        name: base.name,
                        x: base.rect.x,
                        y: base.rect.y,
                        w: base.rect.w,
                        h: base.rect.h,
                        geometry,
                        path,
                        geometry_fallback,
                        adjust_values,
                        fill,
                        stroke: stroke.map(Into::into),
                        shadow: None,
                        transform,
                    })
                    .into_iter()
                    .map(|(primitive, _)| primitive),
                );
                if let Some(text) = text {
                    primitives.push(text_primitive(base.id, base.rect, transform, text));
                }
            }
            ComposedShape::Picture {
                base,
                image_part_path,
                effects,
                crop,
                path,
                stroke,
            } => {
                let transform = transform(&base);
                let (crop, destination) =
                    crop.placement(base.rect.x, base.rect.y, base.rect.w, base.rect.h);
                primitives.push(Primitive::Image {
                    geometry_fallback: false,
                    object_id: base.id,
                    shape_id: None,
                    name: base.name,
                    x: base.rect.x,
                    y: base.rect.y,
                    w: base.rect.w,
                    h: base.rect.h,
                    asset_id: image_part_path,
                    effects,
                    crop,
                    destination,
                    tile: None,
                    path,
                    stroke: stroke.map(Into::into),
                    shadow: None,
                    transform,
                });
            }
            ComposedShape::TablePlaceholder { base } => {
                primitives.push(placeholder(base, Some("Table")))
            }
            ComposedShape::Chart { base, chart } => match chart {
                Some(chart) => primitives.push(composed_chart(base, &chart)),
                None => primitives.push(placeholder(base, Some("Chart"))),
            },
            ComposedShape::Unknown { base } => primitives.push(placeholder(base, None)),
        }
        if primitives.len() > layout::MAX_RENDER_SHAPES {
            return Err("composed slide exceeds the shape limit after expansion".to_owned());
        }
    }

    Ok(SurfaceDisplayList {
        contract_version: CONTRACT_VERSION,
        width: slide.width_px,
        height: slide.height_px,
        background: slide.background.or_else(|| {
            Some(Paint::Solid {
                color: "#ffffff".into(),
            })
        }),
        primitives,
        alt_text: BTreeMap::new(),
        title_shape: None,
    })
}

fn geometry_path(
    geometry: &str,
    adjust_values: &BTreeMap<String, f32>,
    aspect_ratio: f64,
) -> (Vec<exav_office_base::ooxml_drawingml::GeometryPathCommand>, bool) {
    let adjustments = adjust_values
        .iter()
        .map(|(key, value)| (key.clone(), f64::from(*value)))
        .collect();
    match exav_office_base::ooxml_drawingml::connector_geometry_for_rendering(geometry, &adjustments)
        .or_else(|| exav_office_base::ooxml_drawingml::preset_geometry_to_path(geometry, &adjustments, aspect_ratio))
    {
        Some(path) => (path, false),
        None => (
            exav_office_base::ooxml_drawingml::preset_geometry_to_path("rect", &Default::default(), aspect_ratio)
                .unwrap_or_default(),
            true,
        ),
    }
}

fn transform(base: &ShapeBase) -> Transform {
    Transform {
        rotation_deg: base.rotation_deg,
        flip_h: base.flip_h,
        flip_v: base.flip_v,
    }
}

/// The composed contract carries no fonts, so chart text is emitted the way
/// every other run on this path is: paragraphs the host lays out itself.
fn composed_chart(base: ShapeBase, chart: &ChartSpace) -> Primitive {
    let frame = ChartFrame {
        object_id: base.id,
        shape_id: None,
        name: &base.name,
        rect: PlotRect {
            x: f64::from(base.rect.x),
            y: f64::from(base.rect.y),
            w: f64::from(base.rect.w),
            h: f64::from(base.rect.h),
        },
        transform: transform(&base),
    };
    let plotted = chart_primitive(frame, chart, "", MAX_CHART_PRIMITIVES, &mut |text| {
        Ok(Primitive::TextBox {
            text_shadow: None,
            object_id: text.object_id,
            shape_id: None,
            story_id: None,
            placeholder_type: None,
            placeholder_prompt: None,
            x: text.x as f32,
            y: (text.baseline_y - text.font.size_px) as f32,
            w: text.width as f32,
            h: (text.font.size_px * 1.25) as f32,
            anchor: TextAnchor::Top,
            paragraphs: vec![TextParagraph {
                languages: Vec::new(),
                links: Vec::new(),
                align: Some(match text.align {
                    PlotTextAlign::Center => TextAlign::Center,
                    PlotTextAlign::Start => TextAlign::Left,
                }),
                level: 0,
                runs: vec![TextRun {
                    text: text.text.to_owned(),
                    font_family: text.font.family.to_owned(),
                    font_size_pt: (text.font.size_px * 72.0 / 96.0) as f32,
                    bold: text.font.weight >= 600,
                    italic: text.font.italic,
                    underline: false,
                    color: text.color.to_owned(),
                }],
            }],
            lines: Vec::new(),
            overflow: false,
            transform: Transform::default(),
        })
    });
    plotted.unwrap_or_else(|_| placeholder(base, Some("Chart")))
}

fn placeholder(base: ShapeBase, label: Option<&str>) -> Primitive {
    let transform = transform(&base);
    Primitive::Placeholder {
        object_id: base.id,
        shape_id: None,
        name: base.name,
        x: base.rect.x,
        y: base.rect.y,
        w: base.rect.w,
        h: base.rect.h,
        label: label.map(str::to_owned),
        transform,
    }
}

fn text_primitive(
    object_id: u32,
    rect: Rect,
    transform: Transform,
    text: ComposedText,
) -> Primitive {
    Primitive::TextBox {
        text_shadow: None,
        object_id,
        shape_id: None,
        story_id: None,
        placeholder_type: None,
        placeholder_prompt: None,
        x: rect.x,
        y: rect.y,
        w: rect.w,
        h: rect.h,
        anchor: match text.anchor {
            ComposedAnchor::T => TextAnchor::Top,
            ComposedAnchor::Ctr => TextAnchor::Center,
            ComposedAnchor::B => TextAnchor::Bottom,
        },
        paragraphs: text
            .paragraphs
            .into_iter()
            .map(|paragraph| TextParagraph {
                languages: Vec::new(),
                links: Vec::new(),
                align: paragraph.align.map(|align| match align {
                    ComposedAlign::L => TextAlign::Left,
                    ComposedAlign::Ctr => TextAlign::Center,
                    ComposedAlign::R => TextAlign::Right,
                    ComposedAlign::Just => TextAlign::Justify,
                }),
                level: paragraph.level,
                runs: paragraph
                    .runs
                    .into_iter()
                    .map(|run| TextRun {
                        text: run.text,
                        font_family: run.font_family,
                        font_size_pt: run.font_size_pt,
                        bold: run.bold,
                        italic: run.italic,
                        underline: run.underline,
                        color: run.color_hex,
                    })
                    .collect(),
            })
            .collect(),
        lines: Vec::new(),
        overflow: false,
        transform,
    }
}

impl From<ComposedStroke> for Stroke {
    fn from(stroke: ComposedStroke) -> Self {
        Self {
            color: stroke.color_hex,
            width: stroke.width_px,
            dashed: stroke.dash,
            dash_style: None,
            paint: None,
            join: stroke.join,
            head_end: None,
            tail_end: None,
        }
    }
}

