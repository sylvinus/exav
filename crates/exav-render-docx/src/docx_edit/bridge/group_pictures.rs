// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::BTreeMap;
use std::sync::Arc;

use crate::docx_parse::media::MediaTable;
use crate::docx_parse::paragraph::{apply_shape_metadata, parse_alternate_content_branch};
use crate::docx_parse::relationships::{RelationshipMap, parse_relationships};
use crate::docx_parse::shape::{
    Shape, parse_shape_from_drawing, resolve_shape_fill_pictures, shape_for_rendering,
    shape_with_rendered_connectors,
};
use crate::docx_parse::smart_art::{
    SmartArtContext, is_smart_art_drawing, parse_smart_art_from_drawing, smart_art_for_rendering,
};
use crate::docx_parse::xml::{ParseBudget, ParseLimits, XmlElement, parse_xml};
use exav_render_ooxml::ooxml_opc::{PackageBytes, RetainedPackage};
use serde_json::Value;

use crate::docx_edit::identity::SourceStory;
use crate::docx_edit::structured::source::{ENDNOTES_PART, FOOTNOTES_PART, relationship_part};

type StoryShapes = BTreeMap<String, BTreeMap<String, Vec<Value>>>;

#[derive(Clone, Debug, Default)]
pub struct GroupPictureSources {
    shapes: Arc<StoryShapes>,
    media: Option<Arc<MediaTable>>,
}

impl PartialEq for GroupPictureSources {
    fn eq(&self, other: &Self) -> bool {
        self.shapes == other.shapes
            && match (&self.media, &other.media) {
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                (None, None) => true,
                _ => false,
            }
    }
}

pub(crate) fn source_shapes(
    bytes: PackageBytes,
    roots: &std::collections::HashMap<String, SourceStory>,
) -> GroupPictureSources {
    let Ok(package) = RetainedPackage::from_bytes(bytes) else {
        return GroupPictureSources::default();
    };
    let Ok(table) = MediaTable::new(package) else {
        return GroupPictureSources::default();
    };
    let mut sources = BTreeMap::new();
    let package = table.retained_package();
    let media = table.media_map();
    let parts: BTreeMap<_, _> = package
        .parts()
        .enumerate()
        .map(|(index, (path, _))| (path.to_owned(), index))
        .collect();
    let mut smart_art = SmartArtContext::default();
    smart_art.parts = package
        .parts()
        .enumerate()
        .filter(|(_, (path, _))| path.to_ascii_lowercase().starts_with("word/diagrams/"))
        .filter_map(|(index, (path, _))| Some((path.to_owned(), package.read(index).ok()?)))
        .collect();
    if !smart_art
        .parts
        .values()
        .any(|bytes| has_connector_preset(bytes))
    {
        smart_art.parts.clear();
    }
    let mut by_part: BTreeMap<&str, Vec<_>> = BTreeMap::new();
    for (story, source) in roots {
        by_part
            .entry(source.part_uri.trim_start_matches('/'))
            .or_default()
            .push((story.as_str(), source.item_id.as_deref()));
    }
    for (part, story) in [(FOOTNOTES_PART, "footnote"), (ENDNOTES_PART, "endnote")] {
        if parts.contains_key(part) {
            by_part.entry(part).or_default().push((story, None));
        }
    }
    let limits = ParseLimits::default();
    for (path, stories) in by_part {
        let mut budget = ParseBudget::new(&limits);
        let Some(bytes) = parts.get(path).and_then(|index| package.read(*index).ok()) else {
            continue;
        };
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|window| window == needle);
        let picture_group = (has(b":pic") || has(b"<pic") || has(b"txbx"))
            && (has(b"wgp") || has(b"wpc") || has(b"grpSp") || has(b"spTree"));
        let connectors =
            has_connector_preset(&bytes) || (!smart_art.parts.is_empty() && has(b"relIds"));
        if !(picture_group || connectors) {
            continue;
        }
        let Ok(document) = parse_xml(&bytes, path, &mut budget) else {
            continue;
        };
        let Some(root) = document.root() else {
            continue;
        };
        let rel_path = relationship_part(path);
        let relationships = parts
            .get(&rel_path)
            .and_then(|index| package.read(*index).ok())
            .and_then(|bytes| parse_relationships(&bytes, &rel_path, &mut budget).ok())
            .unwrap_or_default();
        for (story, item_id) in stories {
            let separator = matches!(story, "footnote" | "endnote");
            let story_root = if separator {
                let Some(item) = root
                    .child_elements()
                    .find(|item| item.attribute(Some("w"), "type") == Some("separator"))
                else {
                    continue;
                };
                item
            } else if let Some(id) = item_id {
                let Some(item) = root
                    .child_elements()
                    .find(|item| item.attribute(Some("w"), "id") == Some(id))
                else {
                    continue;
                };
                item
            } else {
                root
            };
            let mut shapes = BTreeMap::new();
            collect(
                story_root,
                &relationships,
                &media,
                &mut shapes,
                &mut smart_art,
                &mut budget,
                !separator,
            );
            if !shapes.is_empty() {
                sources.insert(story.to_owned(), shapes);
            }
        }
    }
    GroupPictureSources {
        shapes: Arc::new(sources),
        media: Some(Arc::new(table)),
    }
}

fn has_connector_preset(bytes: &[u8]) -> bool {
    [b"bentConnector".as_slice(), b"curvedConnector2"]
        .into_iter()
        .any(|name| bytes.windows(name.len()).any(|window| window == name))
}

pub(crate) fn preview_connector_sources(
    connectors: crate::docx_parse::s9::PreviewConnectorSources,
    roots: impl Iterator<Item = (String, SourceStory)>,
) -> GroupPictureSources {
    let mut shapes = BTreeMap::new();
    let roots = roots.map(|(story, source)| (story, (source.part_uri, source.item_id)));
    for (story, (path, item)) in roots.chain([
        ("footnote".to_owned(), (FOOTNOTES_PART.to_owned(), None)),
        ("endnote".to_owned(), (ENDNOTES_PART.to_owned(), None)),
    ]) {
        let key = (path.trim_start_matches('/').to_owned(), item);
        let drawings = connectors.get(&key).or_else(|| {
            connectors.iter().find_map(|((path, item), drawings)| {
                (item == &key.1 && path.eq_ignore_ascii_case(&key.0)).then_some(drawings)
            })
        });
        if let Some(drawings) = drawings {
            let mut by_id: BTreeMap<String, Vec<Value>> = BTreeMap::new();
            for (baseline, guides) in drawings {
                by_id
                    .entry(baseline.id.clone().unwrap_or_default())
                    .or_default()
                    .push(serde_json::json!({"baseline": baseline, "guides": guides}));
            }
            shapes.insert(story, by_id);
        }
    }
    GroupPictureSources {
        shapes: Arc::new(shapes),
        media: None,
    }
}

fn has_connector(shape: &Shape) -> bool {
    exav_render_ooxml::ooxml_drawingml::is_corrected_connector_preset(&shape.shape_type)
        || shape.children.iter().flatten().any(has_connector)
}

fn collect(
    node: &XmlElement,
    relationships: &RelationshipMap,
    media: &crate::docx_parse::media::MediaMap,
    shapes: &mut BTreeMap<String, Vec<Value>>,
    smart_art: &mut SmartArtContext,
    budget: &mut ParseBudget<'_>,
    include_pictures: bool,
) {
    if node.name == "w:drawing" {
        if let Some(mut baseline) = parse_shape_from_drawing(node) {
            let mut projected = if include_pictures
                && baseline
                    .scene
                    .as_ref()
                    .and_then(|scene| scene.root.as_ref())
                    .is_some_and(has_picture_or_text)
            {
                shape_for_rendering(node)
            } else {
                None
            };
            let connectors = has_connector(&baseline)
                .then(|| shape_with_rendered_connectors(node))
                .flatten();
            if projected.is_some() || connectors.is_some() {
                resolve_shape_fill_pictures(&mut baseline, Some(relationships), Some(media));
                if let Some(projected) = &mut projected {
                    resolve_shape_fill_pictures(projected, Some(relationships), Some(media));
                }
                apply_shape_metadata(&mut baseline, node);
                shapes
                    .entry(baseline.id.clone().unwrap_or_default())
                    .or_default()
                    .push(serde_json::json!({
                        "baseline": baseline, "projected": projected, "connectors": connectors
                    }));
            }
        } else if !smart_art.parts.is_empty()
            && is_smart_art_drawing(node)
            && let Ok(Some(connectors)) =
                smart_art_for_rendering(node, relationships, media, smart_art, budget)
            && has_connector(&connectors)
            && let Ok(Some(mut baseline)) = parse_smart_art_from_drawing(
                node,
                Some(relationships),
                Some(media),
                Some(smart_art),
                &mut budget.clone(),
            )
        {
            apply_shape_metadata(&mut baseline, node);
            shapes
                .entry(baseline.id.clone().unwrap_or_default())
                .or_default()
                .push(serde_json::json!({"baseline": baseline, "connectors": connectors}));
        }
    }
    if node.local_name() == "AlternateContent" {
        if let Ok(Some((branch, _))) =
            parse_alternate_content_branch(node, Some(relationships), budget, None, false)
        {
            collect(
                branch,
                relationships,
                media,
                shapes,
                smart_art,
                budget,
                include_pictures,
            );
        }
        return;
    }
    for child in node.child_elements() {
        collect(
            child,
            relationships,
            media,
            shapes,
            smart_art,
            budget,
            include_pictures,
        );
    }
}

fn has_picture_or_text(node: &crate::docx_parse::shape::DrawingSceneNode) -> bool {
    node.kind.as_deref() == Some("picture")
        || node
            .shape
            .as_ref()
            .is_some_and(|shape| shape.text_body.is_some())
        || node
            .children
            .as_ref()
            .is_some_and(|children| children.iter().any(has_picture_or_text))
}

fn same_model(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (Some(Value::Number(left)), Some(Value::Number(right))) => left
            .as_f64()
            .zip(right.as_f64())
            .is_some_and(|(left, right)| {
                left == right
                    || (left - right).abs() <= 2.0 * f64::EPSILON * left.abs().max(right.abs())
            }),
        (Some(Value::Array(left)), Some(Value::Array(right))) => {
            left.len() == right.len()
                && left
                    .iter()
                    .zip(right)
                    .all(|(left, right)| same_model(Some(left), Some(right)))
        }
        (Some(Value::Object(left)), Some(Value::Object(right))) => {
            left.len() == right.len()
                && left.iter().all(|(key, value)| {
                    if key == "src" && left.get("type").and_then(Value::as_str) == Some("image") {
                        right.contains_key(key)
                    } else if key == "textBody" {
                        same_text_body(value, right.get(key))
                    } else {
                        same_model(Some(value), right.get(key))
                    }
                })
        }
        _ => left == right,
    }
}

fn same_text_body(left: &Value, right: Option<&Value>) -> bool {
    let (Some(left), Some(right)) = (left.as_object(), right.and_then(Value::as_object)) else {
        return Some(left) == right;
    };
    left.keys()
        .filter(|key| key.as_str() != "content")
        .eq(right.keys().filter(|key| key.as_str() != "content"))
        && left
            .iter()
            .all(|(key, value)| key == "content" || same_model(Some(value), right.get(key)))
}

type TextBodyKey = (Option<String>, usize);

fn text_bodies(value: &Value, bodies: &mut BTreeMap<TextBodyKey, Value>) {
    if let Some(children) = value.as_array() {
        for child in children {
            text_bodies(child, bodies);
        }
    } else if value.is_object() {
        if let Some(body) = value.get("textBody") {
            let key = (
                value.get("id").and_then(Value::as_str).map(str::to_owned),
                bodies.len(),
            );
            bodies.insert(key, body.clone());
        }
        if let Some(children) = value.get("children") {
            text_bodies(children, bodies);
        }
    }
}

fn apply_text_bodies(
    value: &mut Value,
    bodies: &BTreeMap<TextBodyKey, Value>,
    ordinal: &mut usize,
) {
    if let Some(children) = value.as_array_mut() {
        for child in children {
            apply_text_bodies(child, bodies, ordinal);
        }
    } else if value.is_object() {
        if value.get("textBody").is_some() {
            let key = (
                value.get("id").and_then(Value::as_str).map(str::to_owned),
                *ordinal,
            );
            if let Some(body) = bodies.get(&key) {
                value["textBody"] = body.clone();
            }
            *ordinal += 1;
        }
        if let Some(children) = value.get_mut("children") {
            apply_text_bodies(children, bodies, ordinal);
        }
    }
}

pub(super) fn project(
    shape: &Value,
    story: &str,
    sources: &GroupPictureSources,
    media_tokens: bool,
) -> Option<Value> {
    let (_, shapes) = sources
        .shapes
        .iter()
        .filter(|(root, _)| {
            story == root.as_str()
                || story
                    .strip_prefix(root.as_str())
                    .is_some_and(|suffix| suffix.starts_with(':'))
        })
        .max_by_key(|(root, _)| root.len())?;
    let candidates = shapes.get(shape.get("id").and_then(Value::as_str).unwrap_or_default())?;
    let matches = |source: &Value, keys: &[&str]| {
        let baseline = &source["baseline"];
        keys.iter()
            .all(|key| same_model(shape.get(*key), baseline.get(*key)))
    };
    if let Some(children) = candidates.iter().find_map(|source| {
        matches(source, &["scene", "children", "size", "transform"])
            .then(|| source.pointer("/projected/children"))
            .flatten()
    }) {
        let mut bodies = BTreeMap::new();
        text_bodies(&shape["children"], &mut bodies);
        let mut targets = BTreeMap::new();
        text_bodies(children, &mut targets);
        if bodies.keys().eq(targets.keys()) {
            let mut projected = shape.clone();
            projected["children"] = children.clone();
            apply_text_bodies(&mut projected["children"], &bodies, &mut 0);
            let _ = media_tokens;
            return Some(projected);
        }
    }
    let source = candidates.iter().find(|source| {
        (source["connectors"].is_object() || source["guides"].is_array())
            && matches(source, &["children", "shapeType", "geometryPath"])
            && same_model(
                shape.pointer("/scene/root"),
                source["baseline"].pointer("/scene/root"),
            )
    })?;
    let mut projected = raw_projection(shape);
    if let Some(guides) = source.get("guides") {
        let guides: crate::docx_parse::s9::PreviewConnectorGuides =
            serde_json::from_value(guides.clone()).ok()?;
        for (indices, preset, adjustments) in guides {
            let child = indices.iter().try_fold(&mut projected, |shape, index| {
                shape.get_mut("children")?.get_mut(*index)
            });
            if let Some(child) = child
                && let Some(path) =
                    exav_render_ooxml::ooxml_drawingml::connector_geometry_for_rendering(&preset, &adjustments)
            {
                child["geometryPath"] = serde_json::json!(path);
            }
        }
    } else {
        copy_connector_paths(&mut projected, &source["connectors"], &source["baseline"]);
    }
    Some(projected)
}

fn copy_connector_paths(shape: &mut Value, connectors: &Value, baseline: &Value) {
    if let Some(path) = connectors.get("geometryPath")
        && Some(path) != baseline.get("geometryPath")
    {
        shape["geometryPath"] = path.clone();
    }
    if let Some(children) = shape.get_mut("children").and_then(Value::as_array_mut) {
        for ((shape, connectors), baseline) in children
            .iter_mut()
            .zip(connectors["children"].as_array().into_iter().flatten())
            .zip(baseline["children"].as_array().into_iter().flatten())
        {
            copy_connector_paths(shape, connectors, baseline);
        }
    }
}

pub(super) fn raw_projection(shape: &Value) -> Value {
    let mut shape = shape.clone();
    super::group_transforms::project(&mut shape);
    shape
}

