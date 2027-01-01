// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{HashMap, HashSet};
use std::f64::consts::PI;
use std::sync::Arc;

use crate::docx_layout::types::{
    AxisPosition, BlockId, BoxEdges, FieldRun, ImageRunPosition, LineBreakRun, ParagraphAttrs,
    ParagraphBlock, Run, RunFormatting, ShapeBlock, TabRun, TextRun,
};
use crate::docx_parse::{drawingml::resolve_color_value_to_hex, scalars::ColorValue};
use exav_render_ooxml::ooxml_drawingml::ColorTransform;
use serde_json::{Map, Value, json};

use super::RenderEnv;
use crate::docx_edit::fmath;

const EMU_PER_INCH: f64 = 914_400.0;
const PIXELS_PER_INCH: f64 = 96.0;
const MAX_SHAPE_BODY_DEPTH: usize = crate::docx_parse::nesting::MAX_NESTING_CEILING;
const MAX_SHAPE_INLINE_DEPTH: usize = crate::docx_parse::nesting::MAX_INLINE_WRAPPERS;

/// Package context for drawing and field payloads.
#[derive(Clone, Default)]
pub struct ShapeStyles {
    resolver: Option<Arc<crate::docx_edit::seed::StyleResolver>>,
    pub(super) package_depth: usize,
}

impl ShapeStyles {
    pub(super) fn new(doc: &crate::docx_edit::EditingDoc) -> Self {
        Self {
            resolver: doc.shape_style_resolver(),
            package_depth: doc.package_depth.get(),
        }
    }
}

impl std::fmt::Debug for ShapeStyles {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("ShapeStyles")
            .field(&self.resolver.is_some())
            .finish()
    }
}

impl PartialEq for ShapeStyles {
    fn eq(&self, other: &Self) -> bool {
        self.package_depth == other.package_depth
            && match (&self.resolver, &other.resolver) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

struct ShapeRunStyles<'a> {
    env: &'a RenderEnv,
    paragraph: Option<Arc<Value>>,
    defaults: RunFormatting,
}

impl ShapeRunStyles<'_> {
    fn formatting(&self, run: &Value) -> RunFormatting {
        let mut formatting = if let Some(source) = &self.env.shape_styles.resolver {
            let attributes =
                crate::docx_edit::seed::payload(source.render_shape_run_attrs(run, self.paragraph.as_deref()))
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(key, value)| (key.into(), value))
                    .collect();
            let mut formatting = super::lower_run_formatting(Some(&attributes), self.env);
            if let Some(color) = resolve_shape_color(
                field(run, "formatting").and_then(|value| value.get("color")),
                self.env,
            ) {
                formatting.color = Some(color);
            }
            let direct = field(run, "formatting");
            let highlighted = direct
                .and_then(|value| value.get("highlight"))
                .and_then(Value::as_str)
                .is_some_and(|value| value != "none");
            if !highlighted && direct.and_then(|value| value.get("shading")).is_some() {
                formatting.highlight = shape_shading(direct, self.env);
            }
            formatting
        } else {
            shape_run_formatting_with_shading(field(run, "formatting"), self.env)
        };
        super::apply_run_defaults(&mut formatting, &self.defaults);
        formatting
    }

    fn field_formatting(&self, formatting: Option<&Value>) -> RunFormatting {
        self.formatting(&json!({"formatting": formatting}))
    }
}

pub(super) fn lower_shape_json(
    shape: &Value,
    pm_start: u64,
    env: &RenderEnv,
) -> Option<ShapeBlock> {
    lower_shape(shape, format!("shape:{pm_start}"), env, Some(pm_start))
}

/// Whether a drawing's wrap type is `inline`, the one wrap that keeps a drawing
/// in its paragraph's flow.
pub(crate) fn inline_wrap(wrap_type: Option<&str>) -> bool {
    wrap_type == Some("inline")
}

/// A `wp:anchor` shape rather than a `wp:inline` one. A malformed anchor can
/// lose its position and keep only its wrap, so both spellings count.
pub(super) fn anchored_shape(shape: &ShapeBlock) -> bool {
    shape.position.is_some()
        || (shape.wrap_type.is_some() && !inline_wrap(shape.wrap_type.as_deref()))
}

pub(super) fn inline_native_shape(shape: &ShapeBlock) -> bool {
    if anchored_shape(shape) {
        return false;
    }
    if shape.shape_type == "textBox" {
        return false;
    }
    if !(shape.width.is_finite() && shape.height.is_finite()) {
        return false;
    }
    if !(shape.width > 0.0 && shape.height > 0.0) {
        return false;
    }
    if !shape_bbox_finite(shape) {
        return false;
    }
    shape_textless(shape)
}

fn shape_bbox_finite(shape: &ShapeBlock) -> bool {
    for value in &shape.geometry_path {
        if let Some(object) = value.as_object() {
            for (_, number) in object {
                if let Some(number) = number.as_f64()
                    && !number.is_finite()
                {
                    return false;
                }
            }
        }
    }
    for child in &shape.children {
        if let Some(x) = child.x
            && !x.is_finite()
        {
            return false;
        }
        if let Some(y) = child.y
            && !y.is_finite()
        {
            return false;
        }
        if !(child.width.is_finite() && child.height.is_finite()) {
            return false;
        }
        if !shape_bbox_finite(child) {
            return false;
        }
    }
    true
}

fn shape_textless(shape: &ShapeBlock) -> bool {
    if shape.shape_type == "textBox" {
        return false;
    }
    if shape
        .inner_text
        .as_ref()
        .is_some_and(|paragraphs| !paragraphs.is_empty())
    {
        return false;
    }
    shape.children.iter().all(|child| {
        if child.shape_type == "textBox" {
            return false;
        }
        shape_textless(child)
    })
}

fn lower_shape(
    shape: &Value,
    block_id: String,
    env: &RenderEnv,
    pm_start: Option<u64>,
) -> Option<ShapeBlock> {
    let shape_type = string(shape, "shapeType")
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "rect".to_owned());
    let geometry_path = array(shape, "geometryPath")
        .filter(|path| !path.is_empty())
        .cloned()
        .or_else(|| shared_preset_geometry(&shape_type, shape))
        .or_else(|| preset_geometry(&shape_type))
        .or_else(|| {
            object(shape, "position")
                .is_some()
                .then(|| preset_geometry("rect"))
                .flatten()
        })?;
    let size = object(shape, "size");
    let width = size
        .and_then(|value| number_in(value, "width"))
        .filter(|value| *value >= 0.0)
        .map(emu_to_pixels)
        .unwrap_or(100.0);
    let height = size
        .and_then(|value| number_in(value, "height"))
        .filter(|value| *value >= 0.0)
        .map(emu_to_pixels)
        .unwrap_or(80.0);
    let (width, height) = constrain_to_page(width, height, env);
    let offset = object(shape, "offset");
    let children = array(shape, "children")
        .into_iter()
        .flatten()
        .enumerate()
        .filter_map(|(index, child)| {
            lower_shape(child, format!("{block_id}:child:{index}"), env, None)
        })
        .collect();
    let (doc_start, doc_end) = pm_start
        .map(|start| (Some(start as f64), Some((start + 1) as f64)))
        .unwrap_or((None, None));
    let mut nested_sequences = Vec::new();
    let fill = shape_fill(shape, env);
    let background = fill
        .as_ref()
        .filter(|fill| fill["type"] == "solid")
        .and_then(|fill| fill["color"].as_str());
    let inner_text = shape_inner_text(shape, &block_id, &mut nested_sequences, env, background);
    let mut seen = HashSet::new();
    nested_sequences.retain(|name| seen.insert(name.clone()));
    let position = shape_position(shape);

    Some(ShapeBlock {
        sdt_groups: None,
        id: BlockId::Str(block_id),
        shape_type,
        geometry_path,
        fill,
        stroke: shape_stroke(shape, env),
        transform: shape_transform(shape),
        width,
        height,
        x: offset
            .and_then(|value| number_in(value, "x"))
            .map(emu_to_pixels),
        y: offset
            .and_then(|value| number_in(value, "y"))
            .map(emu_to_pixels),
        inner_text,
        nested_sequences,
        inner_measures: None,
        children,
        scene: field(shape, "scene").cloned(),
        effects: shape_effects(shape, env),
        text_body_properties: field(shape, "textBodyProperties")
            .or_else(|| field(shape, "textBody"))
            .map(text_body_in_pixels),
        wrap_distances: field(shape, "wrap").map(|wrap| BoxEdges {
            top: field(wrap, "distT")
                .and_then(Value::as_f64)
                .map_or(0.0, emu_to_pixels),
            right: field(wrap, "distR")
                .and_then(Value::as_f64)
                .map_or(0.0, emu_to_pixels),
            bottom: field(wrap, "distB")
                .and_then(Value::as_f64)
                .map_or(0.0, emu_to_pixels),
            left: field(wrap, "distL")
                .and_then(Value::as_f64)
                .map_or(0.0, emu_to_pixels),
        }),
        wrap_type: field(shape, "wrap").and_then(|wrap| string(wrap, "type")),
        wrap_text: field(shape, "wrap").and_then(|wrap| string(wrap, "wrapText")),
        relative_height: field(shape, "relativeHeight")
            .and_then(Value::as_f64)
            .map(|height| height.max(0.0) as u64)
            .or_else(|| position.as_ref().and_then(|value| value.relative_height)),
        behind_doc: position.as_ref().and_then(|value| value.behind_doc),
        position,
        decorative: field(shape, "decorative").and_then(Value::as_bool),
        title: string(shape, "title"),
        description: string(shape, "description"),
        doc_start,
        doc_end,
        pm_start: doc_start,
        pm_end: doc_end,
    })
}

fn shape_position(shape: &Value) -> Option<ImageRunPosition> {
    let position = field(shape, "position").filter(|value| value.is_object())?;
    let axis = |name| {
        let value = field(position, name)?;
        Some(AxisPosition {
            align: string(value, "alignment").or_else(|| string(value, "align")),
            pos_offset: field(value, "posOffset")
                .or_else(|| field(value, "offset"))
                .and_then(Value::as_f64)
                .map(emu_to_pixels),
            relative_to: string(value, "relativeTo"),
        })
    };
    let simple_pos = field(position, "simplePos").map(|point| {
        let mut point = point.clone();
        for axis in ["x", "y"] {
            if let Some(value) = point.get(axis).and_then(Value::as_f64) {
                point[axis] = json!(emu_to_pixels(value));
            }
        }
        point
    });
    Some(ImageRunPosition {
        horizontal: axis("horizontal"),
        vertical: axis("vertical"),
        use_simple_pos: field(position, "useSimplePos").and_then(Value::as_bool),
        simple_pos,
        relative_height: field(position, "relativeHeight")
            .and_then(Value::as_f64)
            .map(|height| height.max(0.0) as u64),
        behind_doc: field(position, "behindDoc").and_then(Value::as_bool),
    })
}

/// The text body with its insets in page pixels; the model keeps them in EMU
/// like every other length, and layout reads them alongside pixel widths.
fn text_body_in_pixels(properties: &Value) -> Value {
    let mut properties = properties.clone();
    if let Some(margins) = properties.get_mut("margins").and_then(Value::as_object_mut) {
        for side in ["left", "right", "top", "bottom"] {
            if let Some(emu) = margins.get(side).and_then(Value::as_f64) {
                margins.insert(side.to_owned(), Value::from(emu_to_pixels(emu)));
            }
        }
    }
    properties
}

fn shape_fill(shape: &Value, env: &RenderEnv) -> Option<Value> {
    if let Some(paint) = object(shape, "fillPaint")
        && let Some(kind) = string_in(paint, "kind")
    {
        match kind.as_str() {
            "pattern" => {
                let mut fill = Map::new();
                fill.insert("type".to_owned(), Value::String("pattern".to_owned()));
                insert_color(
                    &mut fill,
                    "color",
                    paint
                        .get("foregroundColor")
                        .filter(|value| !value.is_null())
                        .or_else(|| paint.get("color")),
                    env,
                );
                insert_clone(&mut fill, "patternPreset", paint.get("patternPreset"));
                insert_color(
                    &mut fill,
                    "foregroundColor",
                    paint.get("foregroundColor"),
                    env,
                );
                insert_color(
                    &mut fill,
                    "backgroundColor",
                    paint.get("backgroundColor"),
                    env,
                );
                return Some(Value::Object(fill));
            }
            "picture" => {
                let mut fill = Map::new();
                fill.insert("type".to_owned(), Value::String("picture".to_owned()));
                insert_color(&mut fill, "color", paint.get("color"), env);
                if let Some(picture) = paint.get("picture") {
                    insert_clone(
                        &mut fill,
                        "pictureRelId",
                        object_value(picture).and_then(|value| value.get("rId")),
                    );
                    if let Some(src) = object_value(picture)
                        .and_then(|value| value.get("src"))
                        .and_then(Value::as_str)
                        .filter(|value| {
                            value.starts_with("data:")
                                || value.starts_with("blob:")
                                || crate::docx_parse::media::media_token_index(value).is_some()
                        })
                    {
                        fill.insert(
                            "pictureSrc".to_owned(),
                            Value::String(
                                env.media.token_of(src).unwrap_or_else(|| src.to_owned()),
                            ),
                        );
                    }
                }
                for (source, target) in [
                    ("srcRect", "pictureSrcRect"),
                    ("fillMode", "pictureFillMode"),
                    ("tile", "pictureTile"),
                    ("stretchRect", "pictureStretchRect"),
                    ("pictureOpacity", "pictureOpacity"),
                ] {
                    insert_clone(&mut fill, target, paint.get(source));
                }
                return Some(Value::Object(fill));
            }
            "theme" => {
                let mut fill = Map::new();
                fill.insert("type".to_owned(), Value::String("solid".to_owned()));
                insert_color(&mut fill, "color", paint.get("color"), env);
                insert_clone(&mut fill, "themeRefIndex", paint.get("themeRefIndex"));
                return Some(Value::Object(fill));
            }
            _ => {}
        }
    }

    let fill = object(shape, "fill")?;
    let fill_type = string_in(fill, "type")?;
    let mut output = Map::new();
    output.insert("type".to_owned(), Value::String(fill_type.clone()));
    if fill_type == "none" {
        return Some(Value::Object(output));
    }
    insert_color(&mut output, "color", fill.get("color"), env);
    if fill_type == "gradient"
        && let Some(gradient) = fill.get("gradient").and_then(object_value)
    {
        insert_clone(&mut output, "gradientType", gradient.get("type"));
        insert_clone(&mut output, "gradientAngle", gradient.get("angle"));
        if let Some(stops) = gradient.get("stops").and_then(Value::as_array) {
            output.insert(
                "gradientStops".to_owned(),
                Value::Array(
                    stops
                        .iter()
                        .map(|stop| {
                            let mut output = Map::new();
                            if let Some(stop) = object_value(stop) {
                                insert_clone(&mut output, "position", stop.get("position"));
                                output.insert(
                                    "color".to_owned(),
                                    resolve_shape_paint(stop.get("color"), env)
                                        .map(Value::String)
                                        .unwrap_or_else(|| Value::String("#000000".to_owned())),
                                );
                            }
                            Value::Object(output)
                        })
                        .collect(),
                ),
            );
        }
    }
    Some(Value::Object(output))
}

fn shape_stroke(shape: &Value, env: &RenderEnv) -> Option<Value> {
    let outline = object(shape, "outline")?;
    let mut stroke = Map::new();
    let style_color = || {
        let paint = object(shape, "strokePaint")?;
        let fill = paint.get("fill")?;
        (string(fill, "kind").as_deref() == Some("theme")
            && number_in(paint, "themeRefIndex") != Some(0.0))
        .then(|| fill.get("color"))?
    };
    insert_color(
        &mut stroke,
        "color",
        outline
            .get("color")
            .filter(|value| !value.is_null())
            .or_else(style_color),
        env,
    );
    if let Some(width) = number_in(outline, "width") {
        stroke.insert("width".to_owned(), Value::from(emu_to_pixels(width)));
    }
    insert_clone(&mut stroke, "dash", outline.get("style"));
    for key in ["headEnd", "tailEnd"] {
        if let Some(end) = outline
            .get(key)
            .filter(|end| string(end, "type").is_some_and(|kind| kind != "none"))
        {
            stroke.insert(key.to_owned(), end.clone());
        }
    }
    Some(Value::Object(stroke))
}

/// Effects with their lengths in page pixels and their colour resolved, as the painters read them.
fn shape_effects(shape: &Value, env: &RenderEnv) -> Option<Vec<Value>> {
    let effects = array(shape, "effects")?;
    Some(
        effects
            .iter()
            .map(|effect| {
                let mut effect = effect.clone();
                if let Some(map) = effect.as_object_mut() {
                    for key in ["blurRadius", "distance", "size"] {
                        if let Some(emu) = map.get(key).and_then(Value::as_f64) {
                            map.insert(key.to_owned(), Value::from(emu_to_pixels(emu)));
                        }
                    }
                    if map.get("color").is_some_and(Value::is_object) {
                        match resolve_shape_paint(map.get("color"), env) {
                            Some(color) => map.insert("color".to_owned(), Value::String(color)),
                            None => map.remove("color"),
                        };
                    }
                }
                effect
            })
            .collect(),
    )
}

fn shape_transform(shape: &Value) -> Option<Value> {
    let transform = object(shape, "transform")?;
    let mut output = Map::new();
    insert_clone(&mut output, "rotation", transform.get("rotation"));
    if bool_in(transform, "flipH") == Some(true) {
        output.insert("flipH".to_owned(), Value::Bool(true));
    }
    if bool_in(transform, "flipV") == Some(true) {
        output.insert("flipV".to_owned(), Value::Bool(true));
    }
    (!output.is_empty()).then_some(Value::Object(output))
}

fn shape_inner_text(
    shape: &Value,
    block_id: &str,
    nested_sequences: &mut Vec<String>,
    env: &RenderEnv,
    background: Option<&str>,
) -> Option<Vec<ParagraphBlock>> {
    let text_body = object(shape, "textBody")?;
    let content = text_body.get("content")?.as_array()?;
    let mut blocks = Vec::new();
    for (index, block) in content.iter().enumerate() {
        push_shape_body_block(
            block,
            format!("{block_id}:p:{index}"),
            0,
            &mut blocks,
            nested_sequences,
            env,
            (None, background),
        );
    }
    if let Some(spacing) = blocks
        .first_mut()
        .and_then(|first| first.attrs.as_mut())
        .and_then(|attrs| attrs.spacing.as_mut())
        .filter(|spacing| spacing.before_auto == Some(true))
    {
        spacing.before = Some(0.0);
    }
    Some(blocks)
}

/// `ShapeBlock` renders paragraphs only, so nested tables and block SDTs
/// contribute their paragraphs in reading order instead of a grid.
fn push_shape_body_block(
    block: &Value,
    block_id: String,
    depth: usize,
    output: &mut Vec<ParagraphBlock>,
    nested_sequences: &mut Vec<String>,
    env: &RenderEnv,
    backgrounds: (Option<&str>, Option<&str>),
) {
    if depth > MAX_SHAPE_BODY_DEPTH {
        skip_deep_content(block, nested_sequences);
        return;
    }
    match string(block, "type").as_deref() {
        Some("table") => {
            for (row_index, row) in array(block, "rows").into_iter().flatten().enumerate() {
                for (cell_index, cell) in array(row, "cells").into_iter().flatten().enumerate() {
                    let cell_background = shape_shading(field(cell, "formatting"), env);
                    for (index, child) in array(cell, "content").into_iter().flatten().enumerate() {
                        push_shape_body_block(
                            child,
                            format!("{block_id}:r{row_index}c{cell_index}:p:{index}"),
                            depth + 1,
                            output,
                            nested_sequences,
                            env,
                            (cell_background.as_deref().or(backgrounds.0), backgrounds.1),
                        );
                    }
                }
            }
        }
        Some("blockSdt") => {
            for (index, child) in array(block, "content").into_iter().flatten().enumerate() {
                push_shape_body_block(
                    child,
                    format!("{block_id}:sdt:{index}"),
                    depth + 1,
                    output,
                    nested_sequences,
                    env,
                    backgrounds,
                );
            }
        }
        _ => {
            let mut paragraph = shape_paragraph(block, block_id, nested_sequences, env);
            // text box tables lower to plain paragraphs, so the cell fill paints behind them
            if let Some(cell_background) = backgrounds.0 {
                let attrs = paragraph.attrs.get_or_insert_with(Default::default);
                if attrs.shading.is_none() {
                    attrs.shading = Some(cell_background.to_owned());
                }
            }
            super::resolve_paragraph_auto_text_color(&mut paragraph, backgrounds.0, backgrounds.1);
            output.push(paragraph);
        }
    }
}

fn shape_paragraph(
    paragraph: &Value,
    block_id: String,
    nested_sequences: &mut Vec<String>,
    env: &RenderEnv,
) -> ParagraphBlock {
    let (mut values, paragraph_formatting) = if let Some(source) = &env.shape_styles.resolver {
        let (properties, formatting) = source.render_paragraph(paragraph);
        let values: std::collections::BTreeMap<String, exav_render_ooxml::shim::yrs::Any> = crate::docx_edit::seed::payload(properties)
            .unwrap_or_default()
            .into_iter()
            .collect();
        (values, formatting)
    } else {
        let values = object(paragraph, "formatting")
            .into_iter()
            .flatten()
            .filter_map(|(key, value)| {
                Some((
                    key.clone(),
                    crate::docx_edit::seed::any_from_value(value.clone()).ok()?,
                ))
            })
            .collect();
        (values, None)
    };
    values.remove("numPr");
    let alignment =
        super::value_string(values.get("alignment")).and_then(|value| match value.as_str() {
            "both" => Some("justify".to_owned()),
            "left" | "center" | "right" => Some(value),
            _ => None,
        });
    let mut attrs = ParagraphAttrs {
        alignment,
        ..ParagraphAttrs::default()
    };
    super::lower_paragraph_spacing(&values, &mut attrs, env, false);
    super::lower_paragraph_indent(
        &values,
        &crate::docx_edit::list_marker::ListState::default(),
        &mut attrs,
    );
    super::lower_paragraph_tabs(&values, &mut attrs);
    if let Some(bullet) = object(paragraph, "bullet") {
        attrs.list_marker = string_in(bullet, "text");
        attrs.list_is_bullet = Some(true);
        attrs.list_marker_suffix = Some("tab".to_owned());
        attrs.list_marker_font_family = string_in(bullet, "fontFamily");
        attrs.list_marker_font_size = number_in(bullet, "size");
        attrs.list_marker_color = resolve_shape_color(bullet.get("color"), env);
    }
    if env.shape_styles.resolver.is_some() {
        let styled = super::lower_paragraph_attrs(
            &values,
            None,
            env,
            &mut crate::docx_edit::list_marker::ListState::default(),
            false,
        );
        attrs.shading = styled.shading;
        attrs.default_font_size = styled.default_font_size;
        attrs.default_font_family = styled.default_font_family;
    } else {
        attrs.shading = shape_shading(field(paragraph, "formatting"), env);
    }
    let defaults = if env.shape_styles.resolver.is_some() {
        super::paragraph_run_defaults(&values, super::paragraph_chain_size(env, &values), env)
    } else {
        RunFormatting::default()
    };
    let styles = ShapeRunStyles {
        env,
        paragraph: paragraph_formatting,
        defaults,
    };
    let mut runs: Vec<Run> = array(paragraph, "content")
        .into_iter()
        .flatten()
        .flat_map(|content| shape_content_runs(content, 0, nested_sequences, &styles))
        .collect();
    for (index, run) in runs.iter_mut().enumerate() {
        if let Run::Image(image) = run
            && let Some(chart) = image.inline_chart.as_mut()
        {
            chart.id = BlockId::Str(format!("{block_id}:chart:{index}"));
        }
    }
    runs.retain_mut(|run| {
        let formatting = match run {
            Run::Text(run) => &mut run.fmt,
            Run::Tab(run) => &mut run.fmt,
            Run::Field(field) => {
                if field.fmt.hidden == Some(true) && !env.show_hidden_text {
                    nested_sequences.extend(
                        field
                            .instruction
                            .as_deref()
                            .and_then(crate::docx_layout::sequence_fields::sequence_name),
                    );
                    nested_sequences.extend(field.nested_sequences.iter().cloned());
                }
                &mut field.fmt
            }
            _ => return true,
        };
        if env.show_hidden_text {
            formatting.hidden = None;
            true
        } else {
            formatting.hidden != Some(true)
        }
    });
    ParagraphBlock {
        sdt_groups: None,
        id: BlockId::Str(block_id),
        para_id: string(paragraph, "paraId"),
        runs,
        attrs: Some(attrs.into()),
        pm_start: None,
        pm_end: None,
    }
}

fn shape_content_runs(
    content: &Value,
    depth: usize,
    nested_sequences: &mut Vec<String>,
    styles: &ShapeRunStyles<'_>,
) -> Vec<Run> {
    if depth >= MAX_SHAPE_INLINE_DEPTH {
        skip_deep_content(content, nested_sequences);
        return Vec::new();
    }
    match string(content, "type").as_deref() {
        Some("run") => shape_document_runs(content, styles),
        Some("hyperlink") => {
            nested_sequences.extend(crate::docx_edit::seed::hyperlink_sequence_names(content));
            array(content, "structuredChildren")
                .or_else(|| array(content, "children"))
                .into_iter()
                .flatten()
                .flat_map(|child| shape_content_runs(child, depth + 1, nested_sequences, styles))
                .collect()
        }
        Some("inlineSdt") => array(content, "content")
            .into_iter()
            .flatten()
            .flat_map(|child| shape_content_runs(child, depth + 1, nested_sequences, styles))
            .collect(),
        Some("complexField") => match projected_result(content, depth) {
            Some(result) => {
                nested_sequences.extend(
                    string(content, "instruction")
                        .as_deref()
                        .and_then(crate::docx_layout::sequence_fields::sequence_name),
                );
                nested_sequences.extend(crate::docx_edit::seed::nested_sequence_names(content));
                let formatting = field(content, "formatting");
                result
                    .iter()
                    .flat_map(|child| match formatting {
                        // Result runs without their own formatting take the field's.
                        Some(formatting)
                            if string(child, "type").as_deref() == Some("run")
                                && field(child, "formatting").is_none() =>
                        {
                            let mut child = child.clone();
                            child["formatting"] = formatting.clone();
                            shape_content_runs(&child, depth + 1, nested_sequences, styles)
                        }
                        _ => shape_content_runs(child, depth + 1, nested_sequences, styles),
                    })
                    .collect()
            }
            None => vec![shape_field_run(content, styles)],
        },
        Some("simpleField") => vec![shape_field_run(content, styles)],
        _ => Vec::new(),
    }
}

/// Content too deep to lower still names its SEQ fields, so their sequences
/// keep cached results rather than numbering without them.
fn skip_deep_content(content: &Value, nested_sequences: &mut Vec<String>) {
    match string(content, "type").as_deref() {
        Some("complexField" | "simpleField") => nested_sequences.extend(
            string(content, "instruction")
                .as_deref()
                .and_then(crate::docx_layout::sequence_fields::sequence_name),
        ),
        Some("hyperlink") => {
            nested_sequences.extend(crate::docx_edit::seed::hyperlink_sequence_names(content));
        }
        _ => {}
    }
    nested_sequences.extend(crate::docx_edit::seed::nested_sequence_names(content));
}

/// The result of a complex field that holds a hyperlink or a simple field,
/// which shows its parts, as body text does, so a nested PAGE still resolves.
/// A PAGE or NUMPAGES field stays a field, and a field too deep to lower a
/// hyperlink's runs shows its cached text.
fn projected_result(field_value: &Value, depth: usize) -> Option<&Vec<Value>> {
    if depth + 2 >= MAX_SHAPE_INLINE_DEPTH
        || matches!(
            string(field_value, "fieldType").as_deref(),
            Some("PAGE" | "NUMPAGES")
        )
    {
        return None;
    }
    let instruction = string(field_value, "instruction").unwrap_or_default();
    let result = object(field_value, "structuredResult")?
        .get("inline")?
        .as_array()?;
    (!crate::docx_edit::seed::numeric_field_instruction(&instruction)
        && result.iter().any(|child| {
            matches!(
                string(child, "type").as_deref(),
                Some("hyperlink" | "simpleField")
            )
        }))
    .then_some(result)
}

/// A field in shape text, lowered like one in body text: PAGE and NUMPAGES
/// resolve per page, and any other field shows its cached result.
fn shape_field_run(field_value: &Value, styles: &ShapeRunStyles<'_>) -> Run {
    let results = if string(field_value, "type").as_deref() == Some("simpleField") {
        array(field_value, "content")
    } else {
        array(field_value, "fieldResult")
    };
    let mut fallback = String::new();
    let mut formatting = None;
    let mut visible_result = false;
    let mut hidden_result = false;
    for run in results
        .into_iter()
        .flatten()
        .filter(|run| string(run, "type").as_deref() == Some("run"))
    {
        let run_formatting = field(run, "formatting").or_else(|| field(field_value, "formatting"));
        if !visible_result {
            formatting = formatting.or(run_formatting);
        }
        for content in array(run, "content").into_iter().flatten() {
            if string(content, "type").as_deref() == Some("text") {
                let text = string(content, "text").unwrap_or_default();
                if text.is_empty() {
                    continue;
                }
                if !styles.env.show_hidden_text
                    && styles.field_formatting(run_formatting).hidden == Some(true)
                {
                    hidden_result = true;
                    continue;
                }
                if !visible_result {
                    formatting = run_formatting;
                    visible_result = true;
                }
                fallback.push_str(&text);
            }
        }
    }
    let instruction = string(field_value, "instruction").filter(|value| !value.is_empty());
    // A field whose instruction is only digits shows nothing, as in body text.
    if instruction
        .as_deref()
        .is_some_and(crate::docx_edit::seed::numeric_field_instruction)
    {
        fallback.clear();
    }
    let raw_type = string(field_value, "fieldType").unwrap_or_else(|| "OTHER".to_owned());
    let field_type = match raw_type.as_str() {
        "PAGE" | "NUMPAGES" | "DATE" | "TIME" => raw_type.clone(),
        _ => "OTHER".to_owned(),
    };
    let mut fmt = styles.field_formatting(formatting.or_else(|| field(field_value, "formatting")));
    let mut nested_sequences = crate::docx_edit::seed::nested_sequence_names(field_value);
    if hidden_result {
        nested_sequences.extend(
            instruction
                .as_deref()
                .and_then(crate::docx_layout::sequence_fields::sequence_name),
        );
        if !visible_result {
            fmt.hidden = Some(true);
        }
    }
    Run::Field(FieldRun {
        fmt: fmt.into(),
        raw_type: (raw_type != field_type).then_some(raw_type),
        field_type,
        instruction,
        fallback: Some(fallback),
        locked: field_value.get("fldLock").and_then(Value::as_bool) == Some(true),
        nested_sequences,
        pm_start: None,
        pm_end: None,
    })
}

fn shape_document_runs(run: &Value, styles: &ShapeRunStyles<'_>) -> Vec<Run> {
    let env = styles.env;
    let formatting = styles.formatting(run);
    if !env.show_hidden_text && formatting.hidden == Some(true) {
        return Vec::new();
    }
    array(run, "content")
        .into_iter()
        .flatten()
        .filter_map(|content| match string(content, "type").as_deref() {
            Some("text") => string(content, "text")
                .filter(|text| !text.is_empty())
                .map(|text| {
                    let mut fmt = formatting.clone();
                    let text = super::symbol_display_run(&mut fmt, text);
                    Run::Text(TextRun {
                        text,
                        fmt: fmt.into(),
                        pm_start: None,
                        pm_end: None,
                        inline_sdt_widget: None,
                    })
                }),
            Some("tab") => Some(Run::Tab(TabRun {
                fmt: formatting.clone().into(),
                pm_start: None,
                pm_end: None,
                width: None,
                leader_glyphs: None,
            })),
            Some("break") => Some(Run::LineBreak(LineBreakRun {
                pm_start: None,
                pm_end: None,
            })),
            Some(kind @ ("drawing" | "opaqueDrawing")) => {
                let image_key = if kind == "drawing" {
                    "image"
                } else {
                    "preview"
                };
                let image = field(content, image_key)?;
                let values = crate::docx_edit::seed::payload(crate::docx_edit::seed::image_payload(image)).ok()?;
                Some(Run::Image(Box::new(super::lower_image_values(
                    &values.into_iter().collect(),
                    &formatting,
                    env,
                ))))
            }
            Some("chart") => {
                let chart = field(content, "chart")?;
                let payload = crate::docx_edit::seed::chart_payload(chart, &Default::default());
                let values = crate::docx_edit::seed::payload(payload).ok()?;
                let values = values.into_iter().collect();
                let chart = super::lower_chart_block(&values, None, env).ok()??;
                let mut image = super::lower_image_values(&values, &formatting, env);
                image.width = chart.width;
                image.height = chart.height;
                image.inline_chart = Some(Box::new(chart));
                Some(Run::Image(Box::new(image)))
            }
            _ => None,
        })
        .collect()
}

fn shape_shading(formatting: Option<&Value>, env: &RenderEnv) -> Option<String> {
    let shading = field(formatting?, "shading")?;
    let shading = crate::docx_edit::seed::any_from_value(shading.clone()).ok()?;
    super::resolve_paragraph_shading(&shading, env)
}

fn shape_run_formatting_with_shading(source: Option<&Value>, env: &RenderEnv) -> RunFormatting {
    let mut formatting = shape_run_formatting(source, env);
    super::apply_run_defaults(
        &mut formatting,
        &RunFormatting {
            language: env.doc_default_language.clone(),
            ..RunFormatting::default()
        },
    );
    if let Some(slots) = formatting.font_slots.as_mut() {
        super::resolve_font_slots(slots, env);
        formatting.font_family = slots
            .ascii
            .clone()
            .or_else(|| slots.h_ansi.clone())
            .or_else(|| slots.east_asia.clone())
            .or_else(|| slots.cs.clone())
            .filter(|family| !family.is_empty());
    }
    formatting.highlight = shape_shading(source, env);
    formatting
}

fn shape_run_formatting(source: Option<&Value>, env: &RenderEnv) -> RunFormatting {
    let Some(source) = source.and_then(object_value) else {
        return RunFormatting::default();
    };
    let mut output = Map::new();
    for key in ["bold", "italic", "strike", "hidden"] {
        if bool_in(source, key) == Some(true) {
            output.insert(key.to_owned(), Value::Bool(true));
        }
    }
    for (source_key, target_key) in [
        ("boldCs", "boldCs"),
        ("italicCs", "italicCs"),
        ("cs", "complexScript"),
    ] {
        insert_clone(&mut output, target_key, source.get(source_key));
    }
    if source.get("underline").is_some_and(js_truthy) {
        output.insert("underline".to_owned(), Value::Bool(true));
    }
    if let Some(color) = resolve_shape_color(source.get("color"), env) {
        output.insert("color".to_owned(), Value::String(color));
    }
    if let Some(size) = number_in(source, "fontSize") {
        output.insert(
            "fontSize".to_owned(),
            Value::from(super::font_size_pt(size)),
        );
    }
    if let Some(size) = number_in(source, "fontSizeCs") {
        output.insert(
            "fontSizeCs".to_owned(),
            Value::from(super::font_size_pt(size)),
        );
    }
    if let Some(fonts) = source.get("fontFamily").and_then(object_value) {
        output.insert("fontSlots".to_owned(), Value::Object(fonts.clone()));
        if let Some(family) = ["ascii", "hAnsi", "eastAsia", "cs"]
            .iter()
            .find_map(|key| fonts.get(*key).and_then(Value::as_str))
            .filter(|value| !value.is_empty())
        {
            output.insert("fontFamily".to_owned(), Value::String(family.to_owned()));
        }
    }
    insert_clone(&mut output, "language", source.get("language"));
    serde_json::to_string(&Value::Object(output))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn resolve_shape_color(value: Option<&Value>, env: &RenderEnv) -> Option<String> {
    let value = value?.as_object()?;
    let base = shape_base_color(value, env)?;
    let mut color = ColorValue {
        transforms: value
            .get("transforms")
            .and_then(|value| serde_json::from_value(value.clone()).ok())
            .unwrap_or_default(),
        theme_tint: string_in(value, "themeTint"),
        theme_shade: string_in(value, "themeShade"),
        luminance_modulation: number_in(value, "luminanceModulation"),
        luminance_offset: number_in(value, "luminanceOffset"),
        saturation_modulation: number_in(value, "saturationModulation"),
        ..ColorValue::default()
    };
    if ["rgb", "themeColor"].iter().all(|key| {
        value
            .get(*key)
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
    }) {
        color.theme_tint = None;
        color.theme_shade = None;
    }
    if color == ColorValue::default() {
        return Some(base);
    }
    color.rgb = Some(base.clone());
    resolve_color_value_to_hex(Some(&color)).or(Some(base))
}

fn shape_base_color(value: &Map<String, Value>, env: &RenderEnv) -> Option<String> {
    if let Some(rgb) = value
        .get("rgb")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
    {
        return Some(format!("#{rgb}"));
    }
    let slot = value
        .get("themeColor")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())?;
    let color = super::theme_color(slot, env)?;
    Some(format!("#{}", color.trim_start_matches('#')))
}

/// A fill or line colour, with an `#RRGGBBAA` alpha byte when its transforms make it translucent.
fn resolve_shape_paint(value: Option<&Value>, env: &RenderEnv) -> Option<String> {
    let color = resolve_shape_color(value, env)?;
    let transforms: Vec<ColorTransform> = value
        .and_then(|value| value.get("transforms"))
        .and_then(|value| serde_json::from_value(value.clone()).ok())
        .unwrap_or_default();
    let alpha = transforms
        .iter()
        .fold(1.0_f64, |alpha, transform| match transform {
            ColorTransform::Alpha(value) => *value,
            ColorTransform::AlphaMod(value) => alpha * value,
            ColorTransform::AlphaOff(value) => alpha + value,
            _ => alpha,
        })
        .clamp(0.0, 1.0);
    if color.len() != 7 || alpha >= 1.0 {
        return Some(color);
    }
    Some(format!("{color}{:02X}", (alpha * 255.0).round() as u8))
}

fn insert_color(
    output: &mut Map<String, Value>,
    key: &str,
    value: Option<&Value>,
    env: &RenderEnv,
) {
    if let Some(color) = resolve_shape_paint(value, env) {
        output.insert(key.to_owned(), Value::String(color));
    }
}

fn insert_clone(output: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(value) = value.filter(|value| !value.is_null()) {
        output.insert(key.to_owned(), value.clone());
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.as_object()?.get(key).filter(|value| !value.is_null())
}

fn object<'a>(value: &'a Value, key: &str) -> Option<&'a Map<String, Value>> {
    field(value, key)?.as_object()
}

fn object_value(value: &Value) -> Option<&Map<String, Value>> {
    value.as_object()
}

fn array<'a>(value: &'a Value, key: &str) -> Option<&'a Vec<Value>> {
    field(value, key)?.as_array()
}

fn string(value: &Value, key: &str) -> Option<String> {
    value.as_object().and_then(|value| string_in(value, key))
}

fn string_in(value: &Map<String, Value>, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

fn number_in(value: &Map<String, Value>, key: &str) -> Option<f64> {
    value.get(key)?.as_f64().filter(|value| value.is_finite())
}

fn bool_in(value: &Map<String, Value>, key: &str) -> Option<bool> {
    value.get(key)?.as_bool()
}

fn js_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value
            .as_f64()
            .is_some_and(|value| value != 0.0 && !value.is_nan()),
        Value::String(value) => !value.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

fn emu_to_pixels(value: f64) -> f64 {
    value / EMU_PER_INCH * PIXELS_PER_INCH
}

fn constrain_to_page(width: f64, height: f64, env: &RenderEnv) -> (f64, f64) {
    let Some(limit) = env.page_content_height.filter(|limit| *limit > 0.0) else {
        return (width, height);
    };
    if height <= limit {
        return (width, height);
    }
    ((width * (limit / height)).round(), limit)
}

fn command(command_type: &str, points: &[(&str, f64)]) -> Value {
    let mut output = Map::new();
    output.insert("type".to_owned(), Value::String(command_type.to_owned()));
    for (key, value) in points {
        output.insert((*key).to_owned(), Value::from(*value));
    }
    Value::Object(output)
}

fn close() -> Value {
    json!({"type": "close"})
}

fn polygon(points: &[(f64, f64)]) -> Vec<Value> {
    let Some((first, rest)) = points.split_first() else {
        return Vec::new();
    };
    let mut output = vec![command("move", &[("x", first.0), ("y", first.1)])];
    output.extend(
        rest.iter()
            .map(|point| command("line", &[("x", point.0), ("y", point.1)])),
    );
    output.push(close());
    output
}

fn regular_polygon(sides: usize) -> Vec<Value> {
    let points: Vec<_> = (0..sides)
        .map(|index| {
            let angle = -PI / 2.0 + index as f64 * PI * 2.0 / sides as f64;
            (0.5 + fmath::cos(angle) * 0.5, 0.5 + fmath::sin(angle) * 0.5)
        })
        .collect();
    polygon(&points)
}

fn star(points: usize) -> Vec<Value> {
    let vertices: Vec<_> = (0..points * 2)
        .map(|index| {
            let angle = -PI / 2.0 + index as f64 * PI / points as f64;
            let radius = if index % 2 == 0 { 0.5 } else { 0.225 };
            (
                0.5 + fmath::cos(angle) * radius,
                0.5 + fmath::sin(angle) * radius,
            )
        })
        .collect();
    polygon(&vertices)
}

fn arrow(direction: &str) -> Vec<Value> {
    let mut right = polygon(&[
        (0.0, 0.25),
        (0.5, 0.25),
        (0.5, 0.0),
        (1.0, 0.5),
        (0.5, 1.0),
        (0.5, 0.75),
        (0.0, 0.75),
    ]);
    for command in &mut right {
        let Some(command) = command.as_object_mut() else {
            continue;
        };
        if !matches!(
            command.get("type").and_then(Value::as_str),
            Some("move" | "line")
        ) {
            continue;
        }
        let x = command.get("x").and_then(Value::as_f64).unwrap_or(0.0);
        let y = command.get("y").and_then(Value::as_f64).unwrap_or(0.0);
        let (x, y) = match direction {
            "left" => (1.0 - x, y),
            "up" => (y, 1.0 - x),
            "down" => (y, x),
            _ => (x, y),
        };
        command.insert("x".to_owned(), Value::from(x));
        command.insert("y".to_owned(), Value::from(y));
    }
    right
}

fn curved_connector(segments: usize) -> Vec<Value> {
    let mut output = vec![command("move", &[("x", 0.0), ("y", 0.0)])];
    for index in 0..segments - 1 {
        let start = index as f64 / (segments - 1) as f64;
        let end = (index + 1) as f64 / (segments - 1) as f64;
        let middle = start + (end - start) * 0.5;
        output.push(command(
            "cubic",
            &[
                ("cp1x", middle),
                ("cp1y", start),
                ("cp2x", middle),
                ("cp2y", end),
                ("x", end),
                ("y", end),
            ],
        ));
    }
    output
}

fn preset_geometry(shape_type: &str) -> Option<Vec<Value>> {
    Some(match shape_type {
        "rect"
        | "flowChartProcess"
        | "flowChartAlternateProcess"
        | "flowChartPredefinedProcess"
        | "flowChartInternalStorage"
        | "flowChartPreparation"
        | "flowChartMagneticTape"
        | "flowChartMagneticDisk"
        | "flowChartMagneticDrum"
        | "flowChartDisplay"
        | "textBox" => polygon(&[(0.0, 0.0), (1.0, 0.0), (1.0, 1.0), (0.0, 1.0)]),
        "roundRect" | "flowChartTerminator" => {
            let radius = 1.0 / 6.0;
            vec![
                command("move", &[("x", radius), ("y", 0.0)]),
                command("line", &[("x", 1.0 - radius), ("y", 0.0)]),
                command(
                    "quad",
                    &[("cpx", 1.0), ("cpy", 0.0), ("x", 1.0), ("y", radius)],
                ),
                command("line", &[("x", 1.0), ("y", 1.0 - radius)]),
                command(
                    "quad",
                    &[("cpx", 1.0), ("cpy", 1.0), ("x", 1.0 - radius), ("y", 1.0)],
                ),
                command("line", &[("x", radius), ("y", 1.0)]),
                command(
                    "quad",
                    &[("cpx", 0.0), ("cpy", 1.0), ("x", 0.0), ("y", 1.0 - radius)],
                ),
                command("line", &[("x", 0.0), ("y", radius)]),
                command(
                    "quad",
                    &[("cpx", 0.0), ("cpy", 0.0), ("x", radius), ("y", 0.0)],
                ),
                close(),
            ]
        }
        "ellipse" | "flowChartConnector" => {
            let kappa = 0.552_284_749_830_793_6 / 2.0;
            vec![
                command("move", &[("x", 1.0), ("y", 0.5)]),
                command(
                    "cubic",
                    &[
                        ("cp1x", 1.0),
                        ("cp1y", 0.5 + kappa),
                        ("cp2x", 0.5 + kappa),
                        ("cp2y", 1.0),
                        ("x", 0.5),
                        ("y", 1.0),
                    ],
                ),
                command(
                    "cubic",
                    &[
                        ("cp1x", 0.5 - kappa),
                        ("cp1y", 1.0),
                        ("cp2x", 0.0),
                        ("cp2y", 0.5 + kappa),
                        ("x", 0.0),
                        ("y", 0.5),
                    ],
                ),
                command(
                    "cubic",
                    &[
                        ("cp1x", 0.0),
                        ("cp1y", 0.5 - kappa),
                        ("cp2x", 0.5 - kappa),
                        ("cp2y", 0.0),
                        ("x", 0.5),
                        ("y", 0.0),
                    ],
                ),
                command(
                    "cubic",
                    &[
                        ("cp1x", 0.5 + kappa),
                        ("cp1y", 0.0),
                        ("cp2x", 1.0),
                        ("cp2y", 0.5 - kappa),
                        ("x", 1.0),
                        ("y", 0.5),
                    ],
                ),
                close(),
            ]
        }
        "line" | "straightConnector1" => vec![
            command("move", &[("x", 0.0), ("y", 0.0)]),
            command("line", &[("x", 1.0), ("y", 1.0)]),
        ],
        "triangle" | "isosTriangle" => polygon(&[(0.5, 0.0), (1.0, 1.0), (0.0, 1.0)]),
        "rtTriangle" => polygon(&[(0.0, 0.0), (1.0, 1.0), (0.0, 1.0)]),
        "diamond" | "flowChartDecision" => {
            polygon(&[(0.5, 0.0), (1.0, 0.5), (0.5, 1.0), (0.0, 0.5)])
        }
        "parallelogram" | "flowChartInputOutput" | "flowChartManualInput" => {
            polygon(&[(0.25, 0.0), (1.0, 0.0), (0.75, 1.0), (0.0, 1.0)])
        }
        "trapezoid" => polygon(&[(0.2, 0.0), (0.8, 0.0), (1.0, 1.0), (0.0, 1.0)]),
        "pentagon" | "flowChartOffpageConnector" => regular_polygon(5),
        "hexagon" => regular_polygon(6),
        "heptagon" => regular_polygon(7),
        "octagon" => regular_polygon(8),
        "decagon" => regular_polygon(10),
        "dodecagon" => regular_polygon(12),
        "star4" => star(4),
        "star5" => star(5),
        "star6" => star(6),
        "star7" => star(7),
        "star8" => star(8),
        "star10" => star(10),
        "star12" => star(12),
        "star16" => star(16),
        "star24" => star(24),
        "star32" => star(32),
        "curvedConnector3" => curved_connector(3),
        "curvedConnector4" => curved_connector(4),
        "curvedConnector5" => curved_connector(5),
        "rightArrow" => arrow("right"),
        "leftArrow" => arrow("left"),
        "upArrow" => arrow("up"),
        "downArrow" => arrow("down"),
        "leftRightArrow" => polygon(&[
            (0.0, 0.5),
            (0.25, 0.0),
            (0.25, 0.25),
            (0.75, 0.25),
            (0.75, 0.0),
            (1.0, 0.5),
            (0.75, 1.0),
            (0.75, 0.75),
            (0.25, 0.75),
            (0.25, 1.0),
        ]),
        "upDownArrow" => polygon(&[
            (0.5, 0.0),
            (1.0, 0.25),
            (0.75, 0.25),
            (0.75, 0.75),
            (1.0, 0.75),
            (0.5, 1.0),
            (0.0, 0.75),
            (0.25, 0.75),
            (0.25, 0.25),
            (0.0, 0.25),
        ]),
        "chevron" => polygon(&[
            (0.0, 0.0),
            (0.65, 0.0),
            (1.0, 0.5),
            (0.65, 1.0),
            (0.0, 1.0),
            (0.35, 0.5),
        ]),
        "homePlate" => polygon(&[(0.0, 0.0), (0.75, 0.0), (1.0, 0.5), (0.75, 1.0), (0.0, 1.0)]),
        _ => return None,
    })
}

fn shared_preset_geometry(shape_type: &str, shape: &Value) -> Option<Vec<Value>> {
    let size = object(shape, "size");
    let width = size
        .and_then(|value| number_in(value, "width"))
        .unwrap_or(0.0);
    let height = size
        .and_then(|value| number_in(value, "height"))
        .unwrap_or(0.0);
    let aspect = if width.is_finite() && height.is_finite() && width > 0.0 && height > 0.0 {
        width / height
    } else {
        1.0
    };
    let path = crate::docx_parse::drawingml::preset_outline(shape_type, &HashMap::new(), aspect)?;
    path.into_iter()
        .map(|p| {
            serde_json::to_string(&p)
                .ok()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .ok_or(())
        })
        .collect::<Result<Vec<_>, _>>()
        .ok()
        .filter(|path| !path.is_empty())
}

