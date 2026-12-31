// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Text-box drawing metadata and story-dispatch boundary.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ptr::from_ref;

use serde::{Deserialize, Serialize};

use crate::docx_parse::drawingml::{
    ShapeFill, ShapeOutline, parse_fill, parse_outline, resolve_color_value_to_hex,
};
use crate::docx_parse::image::{
    ImagePadding, ImagePosition, ImageSize, ImageWrap, parse_anchor_position, parse_anchor_wrap,
};
use crate::docx_parse::shape::{RelativeRect, Shape, ShapeTextBody, ShapeTextBodyProperties};
use crate::docx_parse::xml::XmlElement;

const MAX_SAFE_DRAWING_NUMBER: f64 = 1_000_000_000_000.0;

type BookmarkIndex = HashMap<*const XmlElement, bool>;

struct Scope {
    index: BookmarkIndex,
}

thread_local! {
    static SCOPE: RefCell<Option<Scope>> = const { RefCell::new(None) };
}

struct BookmarkScope<'a>(Option<&'a XmlElement>);

impl<'a> BookmarkScope<'a> {
    fn open(root: &'a XmlElement) -> Self {
        SCOPE
            .try_with(|slot| {
                let mut scope = slot.borrow_mut();
                if scope.is_some() {
                    return Self(None);
                }
                *scope = Some(Scope {
                    index: index_bookmark_boundaries(root),
                });
                Self(Some(root))
            })
            .unwrap_or(Self(None))
    }
}

impl Drop for BookmarkScope<'_> {
    fn drop(&mut self) {
        if self.0.is_some() {
            SCOPE.with(|slot| *slot.borrow_mut() = None);
        }
    }
}

pub(crate) fn with_bookmark_scope<T>(root: &XmlElement, parse: impl FnOnce() -> T) -> T {
    let _scope = BookmarkScope::open(root);
    parse()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextBox {
    #[serde(rename = "type")]
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub size: ImageSize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub position: Option<ImagePosition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrap: Option<ImageWrap>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fill: Option<ShapeFill>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outline: Option<ShapeOutline>,
    /// Story nodes owned by the block parser.
    pub content: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub margins: Option<ImagePadding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_properties: Option<TextBoxBodyProperties>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TextBoxBodyProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upright: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_center: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub columns: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column_spacing: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wrap: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub horizontal_overflow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vertical_overflow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub margins: Option<ImagePadding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_fit: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub font_scale: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_spacing_reduction: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_word_art: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preset_text_warp: Option<String>,
}

fn text_box_elements(drawing: &XmlElement) -> Option<(&XmlElement, &XmlElement)> {
    let container = drawing
        .child_elements()
        .find(|child| matches!(child.name.as_str(), "wp:inline" | "wp:anchor"))?;
    let graphic = container.child_by_full_name("a:graphic")?;
    let graphic_data = graphic.child_by_full_name("a:graphicData")?;
    let shape = graphic_data.child_by_full_name("wps:wsp")?;
    shape.child_by_full_name("wps:txbx")?;
    Some((container, shape))
}

pub fn get_text_box_content_element(shape: &XmlElement) -> Option<&XmlElement> {
    shape
        .child_by_full_name("wps:txbx")?
        .child_by_full_name("w:txbxContent")
}

/// The model of a standalone text box drawing, with `content` as its text.
pub(crate) fn text_box_shape(
    drawing: &XmlElement,
    content: Vec<serde_json::Value>,
) -> Option<Shape> {
    let (_, element) = text_box_elements(drawing)?;
    let mut shape = crate::docx_parse::shape::parse_shape_from_drawing(drawing)?;
    let body = shape_body_properties(element.child_by_full_name("wps:bodyPr"));
    shape.text_body = Some(ShapeTextBody {
        vertical: body.as_ref().and_then(|body| {
            body.vertical
                .as_deref()
                .filter(|value| *value != "horizontal")
                .map(|_| true)
        }),
        rotation: body.as_ref().and_then(|body| body.rotation),
        anchor: body.as_ref().and_then(|body| body.anchor.clone()),
        anchor_center: body.as_ref().and_then(|body| body.anchor_center),
        auto_fit: body.as_ref().and_then(|body| body.auto_fit.clone()),
        margins: body.as_ref().and_then(|body| body_margins(&body.margins)),
        content,
    });
    shape.text_body_properties = shape.text_body_properties.or(body);
    Some(shape)
}

pub(crate) fn capture_bookmark_source(shape: &mut Shape, source: &XmlElement) {
    if !has_bookmarked_text_box(source) {
        return;
    }
    shape.drawing_xml = Some(source.to_bookmarked_raw_inline_xml());
    shape.drawing_run_xml = None;
    let bodies = shape_text_bodies(shape);
    let hashes: Vec<_> = bodies
        .iter()
        .map(|body| content_sha256(&body.content))
        .collect();
    let mut model = serde_json::json!({
        "frame": crate::docx_parse::smart_art::frame_model(shape),
        "otherSha256": crate::docx_parse::smart_art::other_model_sha256(shape),
        "textBoxContentSha256": hashes,
    });
    if shape.children.is_some()
        && let Some(drawing) = first_drawing(source)
        && let Some((sources, _)) = crate::docx_parse::shape::group_text_box_sources(drawing)
        && sources.len() == bodies.len()
    {
        let mut containers = Vec::new();
        content_paths(drawing, &mut Vec::new(), &mut containers);
        let mask: Vec<bool> = sources.values().map(Option::is_some).collect();
        if mask.iter().filter(|kept| **kept).count() == containers.len() {
            model["textBoxBodies"] = serde_json::json!(mask);
        }
    }
    shape.drawing_model = Some(model);
}

fn first_drawing(element: &XmlElement) -> Option<&XmlElement> {
    if element.name == "w:drawing" {
        return Some(element);
    }
    element.child_elements().find_map(first_drawing)
}

pub(crate) fn content_paths(element: &XmlElement, path: &mut Vec<u32>, paths: &mut Vec<Vec<u32>>) {
    if element.name == "w:txbxContent" {
        paths.push(path.clone());
        return;
    }
    for (index, child) in element.child_elements().enumerate() {
        path.push(index as u32);
        content_paths(child, path, paths);
        path.pop();
    }
}

pub(crate) fn content_sha256(content: &[serde_json::Value]) -> String {
    use exav_render_ooxml::shim::sha2::{Digest, Sha256};

    let model = crate::docx_parse::smart_art::wire_model(serde_json::Value::Array(content.to_vec()));
    format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&model).expect("text box content"))
    )
}

/// An `mc:AlternateContent` holding a bookmarked text box next to another drawing in one
/// branch: no single shape can own its source, so each drawing keeps its own.
pub(crate) fn shares_a_bookmarked_branch(element: &XmlElement) -> bool {
    has_bookmarked_text_box(element)
        && element.child_elements().any(|branch| {
            branch
                .child_elements()
                .filter(|child| matches!(child.local_name(), "drawing" | "pict" | "object"))
                .count()
                > 1
        })
}

pub(crate) fn contains_text_box(element: &XmlElement) -> bool {
    element.name == "w:txbxContent" || element.child_elements().any(contains_text_box)
}

pub(crate) fn has_bookmarked_text_box(element: &XmlElement) -> bool {
    SCOPE
        .try_with(|slot| {
            let scope = slot.borrow();
            has_block_bookmarks(element, false, scope.as_ref().map(|scope| &scope.index))
        })
        .unwrap_or_else(|_| has_block_bookmarks(element, false, None))
}

fn index_bookmark_boundaries(root: &XmlElement) -> BookmarkIndex {
    let mut index = BookmarkIndex::new();
    let mut pending = vec![(root, root.child_elements(), false)];
    while let Some((element, children, contains_boundary)) = pending.last_mut() {
        if let Some(child) = children.next() {
            pending.push((child, child.child_elements(), false));
        } else {
            index.insert(from_ref(*element), *contains_boundary);
            let subtree_has_boundary = *contains_boundary || is_bookmark_boundary(element);
            pending.pop();
            if let Some((_, _, parent_contains_boundary)) = pending.last_mut() {
                *parent_contains_boundary |= subtree_has_boundary;
            }
        }
    }
    index
}

fn has_block_bookmarks(
    element: &XmlElement,
    in_text_box: bool,
    index: Option<&BookmarkIndex>,
) -> bool {
    if index.is_some_and(|index| index.get(&from_ref(element)) == Some(&false)) {
        return false;
    }
    let in_text_box = in_text_box || element.name == "w:txbxContent";
    if in_text_box && element.name == "w:p" {
        return contains_bookmark_boundary(element, index);
    }
    (in_text_box && crate::docx_parse::block::has_direct_block_bookmark(element))
        || element
            .child_elements()
            .any(|child| has_block_bookmarks(child, in_text_box, index))
}

fn contains_bookmark_boundary(element: &XmlElement, index: Option<&BookmarkIndex>) -> bool {
    if index.is_some_and(|index| index.get(&from_ref(element)) == Some(&false)) {
        return false;
    }
    element
        .child_elements()
        .any(|child| is_bookmark_boundary(child) || contains_bookmark_boundary(child, index))
}

fn is_bookmark_boundary(element: &XmlElement) -> bool {
    matches!(element.local_name(), "bookmarkStart" | "bookmarkEnd")
}

pub(crate) fn source_xml(source: &XmlElement) -> String {
    if has_bookmarked_text_box(source) {
        source.to_bookmarked_raw_inline_xml()
    } else {
        source.to_raw_inline_xml()
    }
}

pub(crate) fn shape_text_bodies(shape: &Shape) -> Vec<&ShapeTextBody> {
    fn visit<'a>(shape: &'a Shape, bodies: &mut Vec<&'a ShapeTextBody>) {
        bodies.extend(shape.text_body.iter());
        for child in shape.children.iter().flatten() {
            visit(child, bodies);
        }
    }
    let mut bodies = Vec::new();
    visit(shape, &mut bodies);
    bodies
}

fn shape_body_properties(body: Option<&XmlElement>) -> Option<ShapeTextBodyProperties> {
    let mut properties = crate::docx_parse::shape::parse_text_body_properties(body?);
    properties.rotation = properties.rotation.filter(safe_number);
    properties.upright = properties.upright.filter(|value| *value);
    properties.anchor_center = properties.anchor_center.filter(|value| *value);
    properties.from_word_art = properties.from_word_art.filter(|value| *value);
    (properties != ShapeTextBodyProperties::default()).then_some(properties)
}

fn body_margins(margins: &RelativeRect) -> Option<RelativeRect> {
    (margins.left.is_some()
        || margins.top.is_some()
        || margins.right.is_some()
        || margins.bottom.is_some())
    .then(|| margins.clone())
}

fn safe_number(value: &f64) -> bool {
    value.is_finite() && value.abs() <= MAX_SAFE_DRAWING_NUMBER
}

