// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use exav_render_ooxml::ooxml_drawingml::{
    ColorMap, ColorValue, LineEnd, ShapeFill, ShapeOutline, ShapeStyle, Theme,
    preset_geometry_default_adjustments, preset_geometry_to_path, resolve_color_value_to_hex,
    resolve_color_value_to_hex_with_theme,
};
use crate::pptx_parse::{
    ChartAxis, ChartSpace, GraphicFrameData, Placeholder, PptxPackage, ShapeBase, ShapeNode, Slide,
    SlideLayout, TextAutofit,
};
#[cfg(any(all(), any()))]
use serde::Serialize;
use serde::de::DeserializeOwned;
use exav_render_ooxml::shim::yrs::types::AsPrelim;
use exav_render_ooxml::shim::yrs::types::text::YChange;
use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::{
    Any, Array, ArrayPrelim, ArrayRef, ClientID, Doc, In, Map, MapPrelim, MapRef, Out, ReadTxn,
    StateVector, Text, TextRef, Transact, TransactionMut, Update, WriteTxn,
};

use crate::pptx_edit::comments::{
    baseline_comments, flavor_key, seed_comments, snapshot_comments, snapshot_flavor,
};
use crate::pptx_edit::inherit::{
    SlideContext, inherited_transform, layout_geometry, layout_transform, record_inherited,
};
use crate::pptx_edit::story::{baseline_story, seed_plain_story, seed_story, snapshot_story, validate_story};
use crate::pptx_edit::{
    DeckSession, DeckSnapshot, EditCtx, EditError, EditResult, LineDraft, META, MIGRATE_ORIGIN,
    PendingMedia, PictureDraft, PresetShapeDraft, SHAPES, SLIDE_ORDER, SLIDES, STORIES,
    ShapeAdjustReceipt, ShapeDraft, ShapeFillReceipt, ShapeKind, ShapeReceipt, ShapeRect,
    ShapeSnapshot, ShapeStroke, ShapeStrokeReceipt, ShapeZOrderReceipt, SlideBackgroundReceipt,
    SlideReceipt, SlideScope, SlideSnapshot, TextAutofitMode, TextInsets, TransformReceipt,
};

const SCHEMA_VERSION: f64 = 2.4;
/// Versions [`migrate_doc`] can carry forward. Anything else is unreadable.
const MIGRATABLE_SCHEMA_VERSIONS: [f64; 6] = [1.0, 2.0, 2.1, 2.2, 2.3, SCHEMA_VERSION];
const MAX_GEOMETRY: i64 = 1_000_000_000_000_000;
const MAX_SHAPE_DEPTH: usize = 128;
const EMU_PER_POINT: f64 = 12_700.0;
const MAX_ADJUSTMENTS: usize = 32;
const MAX_ADJUSTMENT_INDEX: usize = 32;
pub(crate) fn seed_doc(doc: &Doc, package: &PptxPackage, fingerprint: &str) -> EditResult<()> {
    let package = package_for_seed(package);
    let package_json =
        serde_json::to_vec(package.as_ref()).map_err(|error| EditError::Json(error.to_string()))?;
    let mut txn = doc.transact_mut_with("pptx:bootstrap");
    let meta = txn.get_or_insert_map(META);
    meta.insert(&mut txn, "schemaVersion", SCHEMA_VERSION);
    meta.insert(&mut txn, "fingerprint", fingerprint);
    meta.insert(&mut txn, "widthEmu", package.presentation.width_emu as f64);
    meta.insert(
        &mut txn,
        "heightEmu",
        package.presentation.height_emu as f64,
    );
    meta.insert(
        &mut txn,
        "packageJson",
        Any::Buffer(Arc::from(package_json)),
    );
    meta.insert(
        &mut txn,
        "commentFlavor",
        flavor_key(package.comment_flavor.unwrap_or_default()),
    );
    let order = txn.get_or_insert_array(SLIDE_ORDER);
    let slides = txn.get_or_insert_map(SLIDES);
    let shapes = txn.get_or_insert_map(SHAPES);
    let stories = txn.get_or_insert_map(STORIES);
    let mut slide_id_by_part: HashMap<String, String> = HashMap::new();

    for (slide_index, slide) in package.slides.iter().enumerate() {
        let theme = crate::pptx_parse::slide_theme(&package, Some(&slide.part_path), None);
        let slide_id = seeded_slide_id(slide_index, package.presentation.slides[slide_index].id);
        order.push_back(&mut txn, slide_id.as_str());
        let slide_map = slides.insert(&mut txn, slide_id.as_str(), MapPrelim::default());
        slide_map.insert(&mut txn, "id", slide_id.as_str());
        slide_map.insert(&mut txn, "sourcePartPath", slide.part_path.as_str());
        if let Some(layout) = &slide.layout_part_path {
            slide_map.insert(&mut txn, "layoutPartPath", layout.as_str());
        }
        if let Some(name) = &slide.name {
            slide_map.insert(&mut txn, "name", name.as_str());
        }
        if !slide.notes.is_empty() {
            slide_map.insert(&mut txn, "notes", slide.notes.as_str());
        }
        let shape_order = slide_map.insert(&mut txn, "shapes", ArrayPrelim::default());
        for (shape_index, shape) in slide.shapes.iter().enumerate() {
            let shape_id = seed_shape(
                &shapes,
                &stories,
                &mut txn,
                &slide_id,
                &shape_index.to_string(),
                shape,
                Some(&theme),
            )?;
            shape_order.push_back(&mut txn, shape_id.as_str());
        }
        slide_id_by_part.insert(slide.part_path.clone(), slide_id);
    }
    seed_comments(&mut txn, &package, &|part| {
        slide_id_by_part.get(part).cloned()
    })?;
    Ok(())
}

fn is_pattern(fill: &Option<ShapeFill>) -> bool {
    fill.as_ref().is_some_and(|fill| fill.pattern.is_some())
}

fn source_fill(fill: &Option<ShapeFill>) -> Option<&ShapeFill> {
    fill.as_ref().filter(|fill| fill.pattern.is_none())
}

fn has_shape_pattern(shapes: &[ShapeNode]) -> bool {
    shapes.iter().any(|node| match node {
        ShapeNode::Shape(shape) => is_pattern(&shape.fill),
        ShapeNode::Group(group) => has_shape_pattern(&group.children),
        _ => false,
    })
}

fn omit_shape_patterns(shapes: &mut [ShapeNode]) {
    for node in shapes {
        match node {
            ShapeNode::Shape(shape) if is_pattern(&shape.fill) => {
                shape.fill = None;
                shape
                    .style
                    .get_or_insert_with(Default::default)
                    .fill_disabled = true;
            }
            ShapeNode::Group(group) => omit_shape_patterns(&mut group.children),
            _ => {}
        }
    }
}

fn package_for_seed(package: &PptxPackage) -> Cow<'_, PptxPackage> {
    let mut parts = package
        .slides
        .iter()
        .map(|part| (&part.background, &part.shapes))
        .chain(
            package
                .layouts
                .iter()
                .map(|part| (&part.background, &part.shapes)),
        )
        .chain(
            package
                .masters
                .iter()
                .map(|part| (&part.background, &part.shapes)),
        );
    if !parts.any(|(fill, shapes)| is_pattern(fill) || has_shape_pattern(shapes))
        && !package
            .diagram_drawings
            .iter()
            .any(|drawing| has_shape_pattern(&drawing.shapes))
    {
        return Cow::Borrowed(package);
    }
    let mut package = package.clone();
    let parts = package
        .slides
        .iter_mut()
        .map(|part| (&mut part.background, &mut part.shapes))
        .chain(
            package
                .layouts
                .iter_mut()
                .map(|part| (&mut part.background, &mut part.shapes)),
        )
        .chain(
            package
                .masters
                .iter_mut()
                .map(|part| (&mut part.background, &mut part.shapes)),
        );
    for (fill, shapes) in parts {
        if is_pattern(fill) {
            *fill = None;
        }
        omit_shape_patterns(shapes);
    }
    for drawing in &mut package.diagram_drawings {
        omit_shape_patterns(&mut drawing.shapes);
    }
    Cow::Owned(package)
}

fn seeded_width(shape: &ShapeNode) -> i64 {
    match shape {
        ShapeNode::GraphicFrame(frame) => frame.laid_out_width(),
        _ => shape_base(shape).transform.width,
    }
}

fn seed_shape(
    shapes: &MapRef,
    stories: &MapRef,
    txn: &mut TransactionMut<'_>,
    slide_id: &str,
    path: &str,
    shape: &ShapeNode,
    theme: Option<&Theme>,
) -> EditResult<String> {
    let shape_id = seeded_shape_id(slide_id, path);
    let shape_map = shapes.insert(txn, shape_id.as_str(), MapPrelim::default());
    let base = shape_base(shape);
    shape_map.insert(txn, "id", shape_id.as_str());
    shape_map.insert(txn, "sourceId", base.id as f64);
    shape_map.insert(txn, "name", base.name.as_str());
    if let Some(title) = alt_text(&base.title) {
        shape_map.insert(txn, "title", title);
    }
    if let Some(description) = alt_text(&base.description) {
        shape_map.insert(txn, "description", description);
    }
    if base.decorative {
        shape_map.insert(txn, "decorative", true);
    }
    shape_map.insert(txn, "x", base.transform.x as f64);
    shape_map.insert(txn, "y", base.transform.y as f64);
    shape_map.insert(txn, "width", seeded_width(shape) as f64);
    shape_map.insert(txn, "height", base.transform.height as f64);
    shape_map.insert(txn, "rotationDeg", base.transform.rotation_deg);
    shape_map.insert(txn, "flipH", base.transform.flip_h);
    shape_map.insert(txn, "flipV", base.transform.flip_v);
    if base.hidden {
        shape_map.insert(txn, "hidden", true);
    }
    insert_json(
        &shape_map,
        txn,
        "placeholderJson",
        base.placeholder.as_ref(),
    )?;

    let mut text_story_ids = Vec::new();
    let mut child_ids = Vec::new();
    match shape {
        ShapeNode::Shape(shape) => {
            shape_map.insert(txn, "kind", "shape");
            shape_map.insert(txn, "geometry", shape.geometry.as_str());
            if !shape.has_preset_geometry {
                shape_map.insert(txn, "hasPresetGeometry", false);
            }
            let mut adjust_values = preset_geometry_default_adjustments(&shape.geometry)
                .into_iter()
                .collect::<BTreeMap<_, _>>();
            adjust_values.extend(shape.adjust_values.clone());
            insert_json(&shape_map, txn, "adjustValuesJson", Some(&adjust_values))?;
            insert_json(&shape_map, txn, "fillJson", shape.fill.as_ref())?;
            insert_json(&shape_map, txn, "outlineJson", shape.outline.as_ref())?;
            if let Some(body) = &shape.text {
                let story_id = format!("story:{shape_id}:0");
                seed_story(stories, txn, &story_id, body, theme)?;
                text_story_ids.push(story_id);
            }
        }
        ShapeNode::Picture(picture) => {
            shape_map.insert(txn, "kind", "picture");
            if picture.aspect_ratio_locked {
                shape_map.insert(txn, "aspectRatioLocked", true);
            }
            shape_map.insert(txn, "geometry", "rect");
            insert_json(&shape_map, txn, "fillJson", picture.fill.as_ref())?;
            insert_json(&shape_map, txn, "outlineJson", picture.outline.as_ref())?;
            if !picture.effects.is_empty() {
                insert_json(&shape_map, txn, "blipEffectsJson", Some(&picture.effects))?;
            }
            if let Some(media) = &picture.media_part_path {
                shape_map.insert(txn, "mediaPartPath", media.as_str());
            }
        }
        ShapeNode::GraphicFrame(frame) => {
            shape_map.insert(txn, "kind", "graphicFrame");
            shape_map.insert(txn, "geometry", "rect");
            insert_json(&shape_map, txn, "graphicJson", Some(&frame.data))?;
            if let crate::pptx_parse::GraphicFrameData::Table(table) = &frame.data {
                for (row_index, row) in table.rows.iter().enumerate() {
                    for (cell_index, cell) in row.cells.iter().enumerate() {
                        let story_id = format!("story:{shape_id}:table:{row_index}:{cell_index}");
                        seed_story(stories, txn, &story_id, &cell.text, theme)?;
                        text_story_ids.push(story_id);
                    }
                }
            }
        }
        ShapeNode::Group(group) => {
            shape_map.insert(txn, "kind", "group");
            shape_map.insert(txn, "geometry", "group");
            for (child_index, child) in group.children.iter().enumerate() {
                child_ids.push(seed_shape(
                    shapes,
                    stories,
                    txn,
                    slide_id,
                    &seeded_child_path(path, child_index),
                    child,
                    theme,
                )?);
            }
        }
    }
    shape_map.insert(txn, "textStories", string_array(&text_story_ids));
    shape_map.insert(txn, "children", string_array(&child_ids));
    Ok(shape_id)
}

fn seeded_slide_id(slide_index: usize, reference_id: u32) -> String {
    format!("slide:{slide_index}:{reference_id}")
}

fn seeded_shape_id(slide_id: &str, path: &str) -> String {
    format!("{slide_id}:shape:{path}")
}

fn seeded_child_path(path: &str, child_index: usize) -> String {
    format!("{path}.{child_index}")
}

fn alt_text(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|text| !text.is_empty())
}

pub(crate) fn shape_base(shape: &ShapeNode) -> &ShapeBase {
    match shape {
        ShapeNode::Shape(shape) => &shape.base,
        ShapeNode::Picture(shape) => &shape.base,
        ShapeNode::GraphicFrame(shape) => &shape.base,
        ShapeNode::Group(shape) => &shape.base,
    }
}

fn insert_json<T: serde::Serialize>(
    map: &MapRef,
    txn: &mut TransactionMut<'_>,
    key: &str,
    value: Option<&T>,
) -> EditResult<()> {
    if let Some(value) = value {
        let json =
            serde_json::to_string(value).map_err(|error| EditError::Json(error.to_string()))?;
        map.insert(txn, key, json);
    }
    Ok(())
}

impl DeckSession {
    pub fn snapshot(&self) -> EditResult<DeckSnapshot> {
        snapshot_doc(&self.doc, &self.package)
    }

    /// Slide ids in deck order, matching `snapshot().slides` without walking shapes.
    pub fn slide_ids(&self) -> EditResult<Vec<String>> {
        live_slide_ids(&self.doc.transact())
    }

    /// Snapshot one slide without materializing the rest of the deck.
    pub fn slide_scope(&self, slide_index: usize) -> EditResult<SlideScope> {
        slide_scope(&self.doc, &self.package, slide_index)
    }

    fn next_slide_id<T: ReadTxn>(&self, slides: &MapRef, txn: &T) -> String {
        loop {
            let id = self.next_id("slide");
            if !slides.contains_key(txn, &id) {
                return id;
            }
        }
    }

    /// Resolves a display-list image from the source package or shared edits.
    pub fn media_bytes(&self, asset_id: &str) -> EditResult<Vec<u8>> {
        if let Some(shape_id) = asset_id.strip_prefix("pending-media:") {
            let txn = self.doc.transact();
            let shape = shape_ref(&txn, shape_id)?;
            let encoded = map_string(&shape, &txn, "pendingMediaBase64")
                .ok_or_else(|| EditError::InvalidState("pending media was not found".to_owned()))?;
            return base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .map_err(|error| {
                    EditError::InvalidState(format!("invalid pending image data: {error}"))
                });
        }
        self.package()
            .media
            .iter()
            .find(|media| media.part_path == asset_id)
            .map(|media| media.bytes.clone())
            .ok_or_else(|| EditError::InvalidState("media part was not found".to_owned()))
    }

}

/// Validates the doc and returns the snapshot it computed internally.
/// Passing the session's parsed package skips decoding `meta.packageJson`.
pub(crate) fn validated_snapshot(doc: &Doc, package: &PptxPackage) -> EditResult<DeckSnapshot> {
    validate_doc_impl(doc, Some(package)).map(|(_, snapshot)| snapshot)
}

fn validate_doc_impl(
    doc: &Doc,
    package: Option<&PptxPackage>,
) -> EditResult<(Option<PptxPackage>, DeckSnapshot)> {
    let mut owned = None;
    let package = {
        let txn = doc.transact();
        let meta = required_map(&txn, META)?;
        validate_schema_version(&meta, &txn)?;
        if map_string(&meta, &txn, "fingerprint").is_none() {
            return Err(EditError::InvalidState("missing fingerprint".to_owned()));
        }
        match package {
            Some(package) => {
                if !matches!(
                    meta.get(&txn, "packageJson"),
                    Some(Out::Any(Any::Buffer(_)))
                ) {
                    return Err(EditError::InvalidState("missing package data".to_owned()));
                }
                package
            }
            None => {
                owned = Some(package_from_meta(&meta, &txn)?);
                owned.as_ref().unwrap()
            }
        }
    };
    let snapshot = snapshot_doc(doc, package)?;
    if snapshot.width_emu <= 0 || snapshot.height_emu <= 0 {
        return Err(EditError::InvalidState(
            "slide dimensions must be positive".to_owned(),
        ));
    }
    for slide in &snapshot.slides {
        if let Some(path) = &slide.layout_part_path
            && !package
                .layouts
                .iter()
                .any(|layout| &layout.part_path == path)
        {
            return Err(EditError::InvalidState(format!(
                "unknown slide layout {path:?}"
            )));
        }
    }
    let txn = doc.transact();
    let stories = required_map(&txn, STORIES)?;
    let mut shapes: Vec<_> = snapshot
        .slides
        .iter()
        .flat_map(|slide| &slide.shapes)
        .collect();
    while let Some(shape) = shapes.pop() {
        shapes.extend(&shape.children);
        crate::pptx_edit::table::validate_structure(shape)?;
        crate::pptx_edit::table::validate_history(&txn, shape)?;
        for story in &shape.text_stories {
            let key = crate::pptx_edit::table::storage_key(&txn, &story.id)?;
            let text = stories
                .get(&txn, &key)
                .and_then(|value| value.cast::<TextRef>().ok())
                .ok_or_else(|| {
                    EditError::InvalidState(format!("story {} is not text", story.id))
                })?;
            validate_story(&text, &txn, &story.id)?;
        }
    }
    Ok((owned, snapshot))
}

/// Shared state for the pending-source import passes run by
/// [`DeckSession::open_from_update_with_source`]: one deserialization of the
/// doc's package plus the seeded source snapshot built at most once.
pub(crate) struct SourceImport<'a> {
    /// The source package the update was seeded from.
    pub(crate) source: &'a PptxPackage,
    /// The doc's package, mutated by each pass and synced back once.
    pub(crate) package: PptxPackage,
    source_snapshot: Option<DeckSnapshot>,
    pub(crate) recovery: crate::pptx_edit::source_run_properties::RecoveryCache,
}

impl<'a> SourceImport<'a> {
    pub(crate) fn new(package: PptxPackage, source: &'a PptxPackage) -> Self {
        Self {
            source,
            package,
            source_snapshot: None,
            recovery: Default::default(),
        }
    }

}

fn schema_version<T: ReadTxn>(meta: &MapRef, txn: &T) -> EditResult<f64> {
    map_number(meta, txn, "schemaVersion")
        .filter(|version| MIGRATABLE_SCHEMA_VERSIONS.contains(version))
        .ok_or_else(|| EditError::InvalidState("unsupported deck schema version".to_owned()))
}

fn validate_schema_version<T: ReadTxn>(meta: &MapRef, txn: &T) -> EditResult<()> {
    schema_version(meta, txn).map(|_| ())
}

fn package_from_meta<T: ReadTxn>(meta: &MapRef, txn: &T) -> EditResult<PptxPackage> {
    let Some(Out::Any(Any::Buffer(bytes))) = meta.get(txn, "packageJson") else {
        return Err(EditError::InvalidState("missing package data".to_owned()));
    };
    serde_json::from_slice(&bytes).map_err(|error| EditError::InvalidState(error.to_string()))
}

pub(crate) fn live_shape_order<T: ReadTxn>(order: &ArrayRef, txn: &T) -> EditResult<Vec<String>> {
    let shapes = required_map(txn, SHAPES)?;
    let mut seen = HashSet::new();
    Ok(string_array_ref(order, txn)
        .into_iter()
        .filter(|id| {
            shapes.contains_key(txn, id)
                && !entry_is_deleted(&shapes, txn, id)
                && seen.insert(id.clone())
        })
        .collect())
}

fn snapshot_slide<T: ReadTxn>(
    slides: &MapRef,
    shapes: &MapRef,
    stories: &MapRef,
    package: &PptxPackage,
    txn: &T,
    slide_id: &str,
) -> EditResult<SlideSnapshot> {
    let SlideParts {
        mut snapshot,
        shape_ids,
        theme,
    } = slide_parts(slides, package, txn, slide_id)?;
    let slide = slide_ref(txn, slide_id)?;
    snapshot.notes = slide_notes(&slide, txn, package);
    (snapshot.background, snapshot.background_edited) = slide_background(&slide, txn, package);
    let context = SlideContext::new(
        package,
        snapshot.source_part_path.as_deref(),
        snapshot.layout_part_path.as_deref(),
    );
    let source_nodes = context.source_nodes_by_id();
    for shape_id in shape_ids {
        snapshot.shapes.push(snapshot_shape(
            shapes,
            stories,
            txn,
            &shape_id,
            &mut HashSet::new(),
            Some(&theme),
            &source_nodes,
        )?);
    }
    record_inherited(&mut snapshot.shapes, &context);
    Ok(snapshot)
}

/// A slide's own fields, without its notes or shapes, and the ids of its live top-level shapes.
pub(crate) struct SlideParts {
    pub snapshot: SlideSnapshot,
    pub shape_ids: Vec<String>,
    pub theme: Theme,
}

pub(crate) fn slide_parts<T: ReadTxn>(
    slides: &MapRef,
    package: &PptxPackage,
    txn: &T,
    slide_id: &str,
) -> EditResult<SlideParts> {
    let slide = live_entry(slides, txn, slide_id)
        .ok_or_else(|| EditError::InvalidState(format!("missing slide {slide_id}")))?;
    let source_part_path = map_string(&slide, txn, "sourcePartPath");
    let layout_part_path = map_string(&slide, txn, "layoutPartPath");
    let theme = crate::pptx_parse::slide_theme(
        package,
        source_part_path.as_deref(),
        layout_part_path.as_deref(),
    );
    let shape_order = slide_shape_order(&slide, txn)?;
    Ok(SlideParts {
        shape_ids: live_shape_order(&shape_order, txn)?,
        snapshot: SlideSnapshot {
            header_footer: None,
            title: None,
            hidden: None,
            layout: None,
            id: slide_id.to_owned(),
            source_part_path,
            layout_part_path,
            name: map_string(&slide, txn, "name"),
            notes: String::new(),
            background: None,
            background_edited: false,
            shapes: Vec::new(),
        },
        theme,
    })
}

pub(crate) fn slide_scope(
    doc: &Doc,
    package: &PptxPackage,
    slide_index: usize,
) -> EditResult<SlideScope> {
    let txn = doc.transact();
    let meta = required_map(&txn, META)?;
    let slides = required_map(&txn, SLIDES)?;
    let shapes = required_map(&txn, SHAPES)?;
    let stories = required_map(&txn, STORIES)?;
    let ids = live_slide_ids(&txn)?;
    if slide_index >= ids.len() {
        return Err(EditError::OutOfBounds {
            index: slide_index.min(u32::MAX as usize) as u32,
            length: ids.len() as u32,
        });
    }
    let slide = snapshot_slide(&slides, &shapes, &stories, package, &txn, &ids[slide_index])?;
    let slide_part_paths = if crate::pptx_edit::paragraph::has_internal_slide_links(package, &slide) {
        ids.iter()
            .map(|id| {
                let slide = live_entry(&slides, &txn, id)
                    .ok_or_else(|| EditError::SlideNotFound(id.clone()))?;
                Ok(map_string(&slide, &txn, "sourcePartPath"))
            })
            .collect::<EditResult<Vec<_>>>()?
    } else {
        Vec::new()
    };
    Ok(SlideScope {
        index: slide_index,
        slide_part_paths,
        slide,
        width_emu: required_i64(&meta, &txn, "widthEmu")?,
        height_emu: required_i64(&meta, &txn, "heightEmu")?,
    })
}

pub(crate) fn snapshot_doc(doc: &Doc, package: &PptxPackage) -> EditResult<DeckSnapshot> {
    #[cfg(any())]
    crate::pptx_edit::test_counters::bump(|work| work.live_snapshots += 1);
    let txn = doc.transact();
    let meta = required_map(&txn, META)?;
    let slides = required_map(&txn, SLIDES)?;
    let shapes = required_map(&txn, SHAPES)?;
    let stories = required_map(&txn, STORIES)?;
    let mut slide_snapshots = Vec::new();
    for slide_id in live_slide_ids(&txn)? {
        slide_snapshots.push(snapshot_slide(
            &slides, &shapes, &stories, package, &txn, &slide_id,
        )?);
    }
    Ok(DeckSnapshot {
        width_emu: required_i64(&meta, &txn, "widthEmu")?,
        height_emu: required_i64(&meta, &txn, "heightEmu")?,
        slides: slide_snapshots,
        comment_flavor: snapshot_flavor(&txn)?,
        comments: snapshot_comments(&txn)?,
    })
}

pub(crate) fn slide_notes<T: ReadTxn>(slide: &MapRef, txn: &T, package: &PptxPackage) -> String {
    if let Some(notes) = map_string(slide, txn, "notes") {
        return notes;
    }
    let source_part_path = map_string(slide, txn, "sourcePartPath");
    package
        .slides
        .iter()
        .find(|source| Some(&source.part_path) == source_part_path.as_ref())
        .map(|source| source.notes.clone())
        .unwrap_or_default()
}

/// The slide's effective background: a stored override, an explicit clear, or
/// the declaration on the source part, and whether an edit changed it from that
/// declaration. A stored fill the writer cannot read or serialize, as a peer may
/// send, is ignored.
pub(crate) fn slide_background<T: ReadTxn>(
    slide: &MapRef,
    txn: &T,
    package: &PptxPackage,
) -> (Option<ShapeFill>, bool) {
    let source_part_path = map_string(slide, txn, "sourcePartPath");
    let source = source_slide(package, source_part_path.as_deref());
    let declared = source.and_then(|source| source_fill(&source.background).cloned());
    let stored = map_string(slide, txn, "backgroundJson")
        .and_then(|json| serde_json::from_str::<ShapeFill>(&json).ok())
        .filter(|fill| validate_background(fill).is_ok())
        .map(|fill| normalized_background(&fill));
    if let Some(background) = stored {
        if declared.as_ref().map(normalized_background).as_ref() == Some(&background) {
            return (declared, false);
        }
        return (Some(background), true);
    }
    if map_bool(slide, txn, "backgroundCleared") == Some(true) {
        let declares =
            declared.is_some() || source.is_some_and(|source| source.declares_background);
        return (None, declares);
    }
    (declared, false)
}

pub(crate) fn source_slide<'a>(
    package: &'a PptxPackage,
    part_path: Option<&str>,
) -> Option<&'a crate::pptx_parse::Slide> {
    package
        .slides
        .iter()
        .find(|source| Some(source.part_path.as_str()) == part_path)
}

/// `fill` with scheme aliases spelled the way the parser reads them and hex
/// digits in upper case, so equal fills compare equal.
pub(crate) fn normalized_background(fill: &ShapeFill) -> ShapeFill {
    let mut fill = fill.clone();
    let stops = fill
        .gradient
        .iter_mut()
        .flat_map(|gradient| gradient.stops.iter_mut().map(|stop| &mut stop.color));
    let pattern_colors = fill
        .pattern
        .iter_mut()
        .flat_map(|pattern| [&mut pattern.fg, &mut pattern.bg]);
    for color in fill.color.iter_mut().chain(stops).chain(pattern_colors) {
        if let Some(rgb) = &mut color.rgb {
            rgb.make_ascii_uppercase();
        }
        let canonical = match color.theme_color.as_deref() {
            Some("bg1") => "background1",
            Some("tx1") => "text1",
            Some("bg2") => "background2",
            Some("tx2") => "text2",
            _ => continue,
        };
        color.theme_color = Some(canonical.to_owned());
    }
    fill
}

/// Rejects backgrounds the writer cannot serialize; `theme` fills only come
/// from parsed sources and are not settable.
pub(crate) fn validate_background(fill: &ShapeFill) -> EditResult<()> {
    if let Some(pattern) = &fill.pattern {
        if fill.fill_type != "pattern" || fill.color.is_some() || fill.gradient.is_some() {
            return Err(EditError::InvalidFill(
                "the background pattern must be the only fill".to_owned(),
            ));
        }
        if !PRESET_PATTERN_VALUES.contains(&pattern.preset.as_str()) {
            return Err(EditError::InvalidFill(format!(
                "unsupported pattern preset {:?}",
                pattern.preset
            )));
        }
        validate_background_color(&pattern.fg)?;
        return validate_background_color(&pattern.bg);
    }
    match fill.fill_type.as_str() {
        "none" => Ok(()),
        "solid" => {
            let color = fill.color.as_ref().ok_or_else(|| {
                EditError::InvalidFill("the background fill is missing its colour".to_owned())
            })?;
            validate_background_color(color)
        }
        "gradient" => {
            let gradient = fill.gradient.as_ref().ok_or_else(|| {
                EditError::InvalidFill(
                    "the background fill is missing its gradient stops".to_owned(),
                )
            })?;
            if gradient.stops.len() < 2 {
                return Err(EditError::InvalidFill(
                    "a gradient background needs at least two stops".to_owned(),
                ));
            }
            if let Some(angle) = gradient.angle
                && !(angle >= 0.0 && (angle * 60_000.0).round() < 21_600_000.0)
            {
                return Err(EditError::InvalidFill(format!(
                    "gradient angle {angle} is outside 0..360 degrees"
                )));
            }
            for stop in &gradient.stops {
                if !stop.position.is_finite() || !(0.0..=100_000.0).contains(&stop.position) {
                    return Err(EditError::InvalidFill(format!(
                        "gradient stop position {} is outside 0..=100000",
                        stop.position
                    )));
                }
                validate_background_color(&stop.color)?;
            }
            Ok(())
        }
        other => Err(EditError::InvalidFill(format!(
            "background fill type {other:?} is not supported"
        ))),
    }
}

const PRESET_PATTERN_VALUES: [&str; 54] = [
    "pct5",
    "pct10",
    "pct20",
    "pct25",
    "pct30",
    "pct40",
    "pct50",
    "pct60",
    "pct70",
    "pct75",
    "pct80",
    "pct90",
    "horz",
    "vert",
    "ltHorz",
    "ltVert",
    "dkHorz",
    "dkVert",
    "narHorz",
    "narVert",
    "dashHorz",
    "dashVert",
    "cross",
    "dnDiag",
    "upDiag",
    "ltDnDiag",
    "ltUpDiag",
    "dkDnDiag",
    "dkUpDiag",
    "wdDnDiag",
    "wdUpDiag",
    "dashDnDiag",
    "dashUpDiag",
    "diagCross",
    "smCheck",
    "lgCheck",
    "smGrid",
    "lgGrid",
    "dotGrid",
    "smConfetti",
    "lgConfetti",
    "horzBrick",
    "diagBrick",
    "solidDmnd",
    "openDmnd",
    "dotDmnd",
    "plaid",
    "sphere",
    "weave",
    "divot",
    "shingle",
    "wave",
    "trellis",
    "zigZag",
];

fn validate_background_color(color: &ColorValue) -> EditResult<()> {
    if let Some(rgb) = &color.rgb {
        if rgb.len() != 6 || !rgb.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(EditError::InvalidFill(format!(
                "background colour {rgb:?} must be a six-digit hex value"
            )));
        }
    } else if !color.theme_color.as_deref().is_some_and(known_scheme_color) {
        return Err(EditError::InvalidFill(
            "the background colour needs an RGB or theme value".to_owned(),
        ));
    }
    for (name, value, minimum) in [
        ("alpha", color.alpha, 0.0),
        ("luminance modulation", color.luminance_modulation, 0.0),
        ("luminance offset", color.luminance_offset, -1.0),
        ("saturation modulation", color.saturation_modulation, 0.0),
    ] {
        if value.is_some_and(|value| !value.is_finite() || !(minimum..=1.0).contains(&value)) {
            return Err(EditError::InvalidFill(format!(
                "background colour {name} is outside {minimum}..=1"
            )));
        }
    }
    for (name, value) in [("tint", &color.theme_tint), ("shade", &color.theme_shade)] {
        if let Some(value) = value
            && (value.len() != 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return Err(EditError::InvalidFill(format!(
                "background colour {name} {value:?} must be two hex digits"
            )));
        }
    }
    for transform in &color.transforms {
        use exav_render_ooxml::ooxml_drawingml::ColorTransform::*;

        let valid = match *transform {
            Tint(value) | Shade(value) | LumMod(value) | SatMod(value) | Alpha(value) => {
                value.is_finite() && (0.0..=1.0).contains(&value)
            }
            LumOff(value) => value.is_finite() && (-1.0..=1.0).contains(&value),
            Hue(value) | HueMod(value) | HueOff(value) | Sat(value) | SatOff(value)
            | Lum(value) | Red(value) | RedMod(value) | RedOff(value) | Green(value)
            | GreenMod(value) | GreenOff(value) | Blue(value) | BlueMod(value) | BlueOff(value)
            | AlphaMod(value) | AlphaOff(value) => value.is_finite(),
            Comp | Inv | Gray | Gamma | InvGamma => true,
        };
        if !valid {
            return Err(EditError::InvalidFill(format!(
                "background colour transform {} has an invalid value",
                transform.xml_name()
            )));
        }
    }
    Ok(())
}

fn known_scheme_color(color: &str) -> bool {
    matches!(
        color,
        "background1"
            | "text1"
            | "background2"
            | "text2"
            | "bg1"
            | "tx1"
            | "bg2"
            | "tx2"
            | "dk1"
            | "lt1"
            | "dk2"
            | "lt2"
            | "accent1"
            | "accent2"
            | "accent3"
            | "accent4"
            | "accent5"
            | "accent6"
            | "hlink"
            | "folHlink"
    )
}

pub(crate) fn snapshot_shape<T: ReadTxn>(
    shapes: &MapRef,
    stories: &MapRef,
    txn: &T,
    shape_id: &str,
    visiting: &mut HashSet<String>,
    theme: Option<&Theme>,
    source_nodes: &HashMap<u32, &ShapeNode>,
) -> EditResult<ShapeSnapshot> {
    if visiting.len() >= MAX_SHAPE_DEPTH {
        return Err(EditError::InvalidState(format!(
            "shape nesting exceeds {MAX_SHAPE_DEPTH} levels"
        )));
    }
    if !visiting.insert(shape_id.to_owned()) {
        return Err(EditError::InvalidState(format!(
            "shape cycle at {shape_id}"
        )));
    }
    let ShapeParts {
        mut snapshot,
        story_ids,
        child_ids,
    } = shape_parts(shapes, txn, shape_id, theme)?;
    let source_node = source_nodes.get(&snapshot.source_id).copied();
    let (autofit, text_insets) = shape_body_properties(source_node);
    snapshot.autofit = snapshot.autofit.or(autofit);
    snapshot.text_insets = snapshot.text_insets.or(text_insets);
    for story_id in story_ids {
        let key = crate::pptx_edit::table::storage_key(txn, &story_id)?;
        let story = stories
            .get(txn, &key)
            .and_then(|value| value.cast::<TextRef>().ok())
            .ok_or_else(|| EditError::InvalidState(format!("missing story {story_id}")))?;
        snapshot
            .text_stories
            .push(snapshot_story(&story, txn, &story_id)?);
    }
    for child_id in child_ids {
        snapshot.children.push(snapshot_shape(
            shapes,
            stories,
            txn,
            &child_id,
            visiting,
            theme,
            source_nodes,
        )?);
    }
    visiting.remove(shape_id);
    let shape = shape_ref(txn, shape_id)?;
    snapshot.graphic = optional_json(&shape, txn, "graphicJson")?;
    snapshot.pending_media = match (
        map_string(&shape, txn, "pendingMediaBase64"),
        map_string(&shape, txn, "pendingMediaContentType"),
    ) {
        (Some(base64), Some(content_type)) => Some(PendingMedia {
            content_type,
            base64,
        }),
        _ => None,
    };
    Ok(snapshot)
}

fn shape_body_properties(
    node: Option<&ShapeNode>,
) -> (Option<TextAutofitMode>, Option<TextInsets>) {
    let Some(body) = node.and_then(|node| match node {
        ShapeNode::Shape(shape) => shape.text.as_ref(),
        _ => None,
    }) else {
        return (None, None);
    };
    let autofit = match body.autofit {
        Some(TextAutofit::Normal { .. }) => Some(TextAutofitMode::Normal),
        Some(TextAutofit::None) => Some(TextAutofitMode::None),
        Some(TextAutofit::Shape) | None => None,
    };
    let insets = TextInsets {
        left: body.inset_left,
        top: body.inset_top,
        right: body.inset_right,
        bottom: body.inset_bottom,
    };
    (autofit, (!insets.is_empty()).then_some(insets))
}

/// A shape's own fields, without its stories, children, graphic payload or unsaved image data,
/// and the ids of its stories and children.
pub(crate) struct ShapeParts {
    pub snapshot: ShapeSnapshot,
    pub story_ids: Vec<String>,
    pub child_ids: Vec<String>,
}

pub(crate) fn shape_parts<T: ReadTxn>(
    shapes: &MapRef,
    txn: &T,
    shape_id: &str,
    theme: Option<&Theme>,
) -> EditResult<ShapeParts> {
    let shape = live_entry(shapes, txn, shape_id)
        .ok_or_else(|| EditError::InvalidState(format!("missing shape {shape_id}")))?;
    let story_ids = map_string_array(&shape, txn, "textStories")?;
    let child_ids = map_string_array(&shape, txn, "children")?;
    let fill: Option<ShapeFill> = optional_json::<ShapeFill, _>(&shape, txn, "fillJson")?
        .filter(|fill| fill.pattern.is_none());
    let outline: Option<ShapeOutline> = optional_json(&shape, txn, "outlineJson")?;
    let resolved_fill_color = fill
        .as_ref()
        .filter(|fill| fill.fill_type != "none")
        .and_then(|fill| resolve_color_value_to_hex_with_theme(fill.color.as_ref(), theme));
    let resolved_outline_color = outline
        .as_ref()
        .and_then(|outline| resolve_color_value_to_hex_with_theme(outline.color.as_ref(), theme));
    let autofit = map_string(&shape, txn, "autofit")
        .map(|value| parse_autofit_mode(&value))
        .transpose()?;
    let text_insets: Option<TextInsets> = optional_json(&shape, txn, "textInsetsJson")?
        .filter(|insets: &TextInsets| !insets.is_empty());
    validate_text_insets(text_insets.as_ref()).map_err(EditError::InvalidState)?;
    let snapshot = ShapeSnapshot {
        id: shape_id.to_owned(),
        source_id: required_u32(&shape, txn, "sourceId")?,
        kind: parse_shape_kind(&required_string(&shape, txn, "kind")?)?,
        name: required_string(&shape, txn, "name")?,
        title: map_string(&shape, txn, "title").filter(|text| !text.is_empty()),
        description: map_string(&shape, txn, "description").filter(|text| !text.is_empty()),
        decorative: map_bool(&shape, txn, "decorative").unwrap_or_default(),
        x: required_i64(&shape, txn, "x")?,
        y: required_i64(&shape, txn, "y")?,
        width: required_i64(&shape, txn, "width")?,
        height: required_i64(&shape, txn, "height")?,
        rotation_deg: map_number(&shape, txn, "rotationDeg").unwrap_or_default(),
        flip_h: map_bool(&shape, txn, "flipH").unwrap_or_default(),
        flip_v: map_bool(&shape, txn, "flipV").unwrap_or_default(),
        inherited: None,
        hidden: map_bool(&shape, txn, "hidden").unwrap_or_default(),
        text_box: map_bool(&shape, txn, "textBox").unwrap_or_default(),
        autofit,
        text_insets,
        aspect_ratio_locked: map_bool(&shape, txn, "aspectRatioLocked").unwrap_or_default(),
        geometry: required_string(&shape, txn, "geometry")?,
        adjust_values: optional_json(&shape, txn, "adjustValuesJson")?.unwrap_or_default(),
        placeholder: optional_json(&shape, txn, "placeholderJson")?,
        fill,
        resolved_fill_color,
        outline,
        resolved_outline_color,
        media_part_path: map_string(&shape, txn, "mediaPartPath"),
        pending_media: None,
        blip_effects: optional_json(&shape, txn, "blipEffectsJson")?.unwrap_or_default(),
        table_structure: optional_json(&shape, txn, "tableStructureJson")?,
        graphic: None,
        text_stories: Vec::new(),
        children: Vec::new(),
    };
    Ok(ShapeParts {
        snapshot,
        story_ids,
        child_ids,
    })
}

/// The seed state `snapshot_doc` reads back for `package`, computed without
/// materializing a scratch document. `save` diffs the live doc against this.
pub fn baseline_snapshot(package: &PptxPackage) -> EditResult<DeckSnapshot> {
    seeded_snapshot(package, true)
}

fn seeded_snapshot(package: &PptxPackage, color_map: bool) -> EditResult<DeckSnapshot> {
    #[cfg(any())]
    crate::pptx_edit::test_counters::bump(|work| work.seeded_snapshots += 1);
    let mut slide_id_by_part = HashMap::new();
    let mut slides = Vec::with_capacity(package.slides.len());
    for (slide_index, slide) in package.slides.iter().enumerate() {
        let slide_id = seeded_slide_id(
            slide_index,
            package
                .presentation
                .slides
                .get(slide_index)
                .ok_or_else(|| {
                    EditError::InvalidState(format!(
                        "missing slide reference for slide {slide_index}"
                    ))
                })?
                .id,
        );
        slide_id_by_part.insert(slide.part_path.clone(), slide_id.clone());
        slides.push(baseline_slide(package, slide, slide_id, color_map)?);
    }
    Ok(DeckSnapshot {
        width_emu: baseline_integer("widthEmu", package.presentation.width_emu)?,
        height_emu: baseline_integer("heightEmu", package.presentation.height_emu)?,
        slides,
        comment_flavor: package.comment_flavor.unwrap_or_default(),
        comments: baseline_comments(package, &|part| slide_id_by_part.get(part).cloned()),
    })
}

fn baseline_slide(
    package: &PptxPackage,
    slide: &Slide,
    slide_id: String,
    color_map: bool,
) -> EditResult<SlideSnapshot> {
    let mut theme = crate::pptx_parse::slide_theme(
        package,
        Some(&slide.part_path),
        slide.layout_part_path.as_deref(),
    );
    if !color_map {
        theme.color_map = ColorMap::default();
    }
    let context = SlideContext::new(
        package,
        Some(&slide.part_path),
        slide.layout_part_path.as_deref(),
    );
    let source_nodes = context.source_nodes_by_id();
    let mut shapes = Vec::with_capacity(slide.shapes.len());
    for (shape_index, shape) in slide.shapes.iter().enumerate() {
        shapes.push(baseline_shape(
            &slide_id,
            &shape_index.to_string(),
            shape,
            Some(&theme),
            &source_nodes,
        )?);
    }
    record_inherited(&mut shapes, &context);
    Ok(SlideSnapshot {
        header_footer: None,
        title: None,
        hidden: None,
        layout: None,
        id: slide_id,
        source_part_path: Some(slide.part_path.clone()),
        layout_part_path: slide.layout_part_path.clone(),
        name: slide.name.clone(),
        notes: slide.notes.clone(),
        background: source_fill(&slide.background).cloned(),
        background_edited: false,
        shapes,
    })
}

fn baseline_shape(
    slide_id: &str,
    path: &str,
    shape: &ShapeNode,
    theme: Option<&Theme>,
    source_nodes: &HashMap<u32, &ShapeNode>,
) -> EditResult<ShapeSnapshot> {
    let shape_id = seeded_shape_id(slide_id, path);
    let base = shape_base(shape);
    let (autofit, text_insets) = shape_body_properties(source_nodes.get(&base.id).copied());
    let transform = &base.transform;
    let kind;
    let geometry;
    let mut text_stories = Vec::new();
    let mut children = Vec::new();
    let mut adjust_values = BTreeMap::new();
    let mut fill = None;
    let mut outline = None;
    let mut media_part_path = None;
    let mut blip_effects = Vec::new();
    let mut graphic = None;
    match shape {
        ShapeNode::Shape(shape) => {
            kind = ShapeKind::Shape;
            geometry = shape.geometry.clone();
            let mut values = preset_geometry_default_adjustments(&shape.geometry)
                .into_iter()
                .collect::<BTreeMap<_, _>>();
            values.extend(shape.adjust_values.clone());
            adjust_values = baseline_json(&values)?;
            if let Some(body) = &shape.text {
                text_stories.push(baseline_story(&format!("story:{shape_id}:0"), body, theme)?);
            }
            if !is_pattern(&shape.fill) {
                fill = baseline_json_option(&shape.fill)?;
            }
            outline = baseline_json_option(&shape.outline)?;
        }
        ShapeNode::Picture(picture) => {
            kind = ShapeKind::Picture;
            geometry = "rect".to_owned();
            fill = baseline_json_option(&picture.fill)?;
            outline = baseline_json_option(&picture.outline)?;
            if !picture.effects.is_empty() {
                blip_effects = baseline_json(&picture.effects)?;
            }
            media_part_path = picture.media_part_path.clone();
        }
        ShapeNode::GraphicFrame(frame) => {
            kind = ShapeKind::GraphicFrame;
            geometry = "rect".to_owned();
            graphic = Some(baseline_json(&frame.data)?);
            if let GraphicFrameData::Table(table) = &frame.data {
                for (row_index, row) in table.rows.iter().enumerate() {
                    for (cell_index, cell) in row.cells.iter().enumerate() {
                        text_stories.push(baseline_story(
                            &format!("story:{shape_id}:table:{row_index}:{cell_index}"),
                            &cell.text,
                            theme,
                        )?);
                    }
                }
            }
        }
        ShapeNode::Group(group) => {
            kind = ShapeKind::Group;
            geometry = "group".to_owned();
            for (child_index, child) in group.children.iter().enumerate() {
                children.push(baseline_shape(
                    slide_id,
                    &seeded_child_path(path, child_index),
                    child,
                    theme,
                    source_nodes,
                )?);
            }
        }
    }
    let resolved_fill_color = fill
        .as_ref()
        .filter(|fill| fill.fill_type != "none")
        .and_then(|fill| resolve_color_value_to_hex_with_theme(fill.color.as_ref(), theme));
    let resolved_outline_color = outline
        .as_ref()
        .and_then(|outline| resolve_color_value_to_hex_with_theme(outline.color.as_ref(), theme));
    Ok(ShapeSnapshot {
        id: shape_id,
        source_id: base.id,
        kind,
        name: base.name.clone(),
        title: alt_text(&base.title).map(str::to_owned),
        description: alt_text(&base.description).map(str::to_owned),
        decorative: base.decorative,
        x: baseline_integer("x", transform.x)?,
        y: baseline_integer("y", transform.y)?,
        width: baseline_integer("width", seeded_width(shape))?,
        height: baseline_integer("height", transform.height)?,
        rotation_deg: if transform.rotation_deg.is_finite() {
            transform.rotation_deg
        } else {
            0.0
        },
        flip_h: transform.flip_h,
        flip_v: transform.flip_v,
        inherited: None,
        hidden: base.hidden,
        text_box: false,
        autofit,
        text_insets,
        aspect_ratio_locked: matches!(shape, ShapeNode::Picture(picture) if picture.aspect_ratio_locked),
        geometry,
        adjust_values,
        placeholder: baseline_json_option(&base.placeholder)?,
        fill,
        resolved_fill_color,
        outline,
        resolved_outline_color,
        media_part_path,
        pending_media: None,
        blip_effects,
        table_structure: None,
        graphic,
        text_stories,
        children,
    })
}

/// `required_i64` semantics for a value seeded as `f64`.
fn baseline_integer(key: &str, value: i64) -> EditResult<i64> {
    let number = value as f64;
    if !number.is_finite() || number.fract() != 0.0 || number.abs() > MAX_GEOMETRY as f64 {
        return Err(EditError::InvalidState(format!("invalid integer {key}")));
    }
    Ok(number as i64)
}

/// `insert_json` + `optional_json` without the document: seeded fields arrive
/// in the baseline snapshot JSON-normalized.
fn baseline_json<T: serde::Serialize + DeserializeOwned>(value: &T) -> EditResult<T> {
    let json = serde_json::to_string(value).map_err(|error| EditError::Json(error.to_string()))?;
    serde_json::from_str(&json).map_err(|error| EditError::InvalidState(error.to_string()))
}

fn baseline_json_option<T: serde::Serialize + DeserializeOwned>(
    value: &Option<T>,
) -> EditResult<Option<T>> {
    value.as_ref().map(baseline_json).transpose()
}

fn parse_shape_kind(value: &str) -> EditResult<ShapeKind> {
    match value {
        "shape" => Ok(ShapeKind::Shape),
        "picture" => Ok(ShapeKind::Picture),
        "graphicFrame" => Ok(ShapeKind::GraphicFrame),
        "group" => Ok(ShapeKind::Group),
        _ => Err(EditError::InvalidState(format!(
            "unknown shape kind {value}"
        ))),
    }
}

fn parse_autofit_mode(value: &str) -> EditResult<TextAutofitMode> {
    match value {
        "normal" => Ok(TextAutofitMode::Normal),
        "none" => Ok(TextAutofitMode::None),
        other => Err(EditError::InvalidState(format!(
            "unknown autofit mode {other:?}"
        ))),
    }
}

fn validate_text_insets(insets: Option<&TextInsets>) -> Result<(), String> {
    let Some(insets) = insets else {
        return Ok(());
    };
    let max = i64::from(i32::MAX);
    for (side, value) in [
        ("left", insets.left),
        ("top", insets.top),
        ("right", insets.right),
        ("bottom", insets.bottom),
    ] {
        if let Some(emu) = value
            && !(0..=max).contains(&emu)
        {
            return Err(format!(
                "textInsets.{side} ({emu}) must be between 0 and {max}"
            ));
        }
    }
    Ok(())
}

pub(crate) fn required_order<T: ReadTxn>(txn: &T) -> EditResult<ArrayRef> {
    txn.get_array(SLIDE_ORDER)
        .ok_or_else(|| EditError::InvalidState("missing slide order".to_owned()))
}

/// The visible slide order as `(raw order index, id)`: the first entry of each id that has a slide.
pub(crate) fn live_slide_order<T: ReadTxn>(txn: &T) -> EditResult<Vec<(u32, String)>> {
    let order = required_order(txn)?;
    let slides = required_map(txn, SLIDES)?;
    let mut seen = HashSet::new();
    Ok(order
        .iter(txn)
        .enumerate()
        .filter_map(|(index, value)| {
            let id = out_string(&value)?;
            let live = slides.contains_key(txn, &id)
                && !entry_is_deleted(&slides, txn, &id)
                && seen.insert(id.clone());
            live.then_some((index as u32, id))
        })
        .collect())
}

pub(crate) fn live_slide_ids<T: ReadTxn>(txn: &T) -> EditResult<Vec<String>> {
    Ok(live_slide_order(txn)?
        .into_iter()
        .map(|(_, id)| id)
        .collect())
}

pub(crate) fn required_map<T: ReadTxn>(txn: &T, name: &str) -> EditResult<MapRef> {
    txn.get_map(name)
        .ok_or_else(|| EditError::InvalidState(format!("missing {name}")))
}

pub(crate) fn slide_ref<T: ReadTxn>(txn: &T, slide_id: &str) -> EditResult<MapRef> {
    live_entry(&required_map(txn, SLIDES)?, txn, slide_id)
        .ok_or_else(|| EditError::SlideNotFound(slide_id.to_owned()))
}

pub(crate) fn shape_ref<T: ReadTxn>(txn: &T, shape_id: &str) -> EditResult<MapRef> {
    live_entry(&required_map(txn, SHAPES)?, txn, shape_id)
        .ok_or_else(|| EditError::ShapeNotFound(shape_id.to_owned()))
}

/// The identity is an undoable membership marker; deleting it keeps the map's content merging.
fn live_entry<T: ReadTxn>(entries: &MapRef, txn: &T, id: &str) -> Option<MapRef> {
    entries
        .get(txn, id)
        .and_then(|value| value.cast::<MapRef>().ok())
        .filter(|entry| entry.contains_key(txn, "id"))
}

fn entry_is_deleted<T: ReadTxn>(entries: &MapRef, txn: &T, id: &str) -> bool {
    entries
        .get(txn, id)
        .and_then(|value| value.cast::<MapRef>().ok())
        .is_some_and(|entry| !entry.contains_key(txn, "id"))
}

pub(crate) fn slide_shape_order<T: ReadTxn>(slide: &MapRef, txn: &T) -> EditResult<ArrayRef> {
    slide
        .get(txn, "shapes")
        .and_then(|value| value.cast::<ArrayRef>().ok())
        .ok_or_else(|| EditError::InvalidState("slide has no shape order".to_owned()))
}

pub(crate) fn string_array_ref<T: ReadTxn>(array: &ArrayRef, txn: &T) -> Vec<String> {
    array
        .iter(txn)
        .filter_map(|value| out_string(&value))
        .collect()
}

pub(crate) fn map_string_array<T: ReadTxn>(
    map: &MapRef,
    txn: &T,
    key: &str,
) -> EditResult<Vec<String>> {
    match map.get(txn, key) {
        Some(Out::Any(Any::Array(values))) => Ok(values
            .iter()
            .filter_map(|value| match value {
                Any::String(value) => Some(value.to_string()),
                _ => None,
            })
            .collect()),
        None => Ok(Vec::new()),
        _ => Err(EditError::InvalidState(format!("{key} is not an array"))),
    }
}

fn string_array(values: &[String]) -> Any {
    Any::Array(Arc::from(
        values
            .iter()
            .map(|value| Any::from(value.as_str()))
            .collect::<Vec<_>>(),
    ))
}

fn shape_rect<T: ReadTxn>(shape: &MapRef, txn: &T) -> EditResult<ShapeRect> {
    Ok(ShapeRect {
        x: required_i64(shape, txn, "x")?,
        y: required_i64(shape, txn, "y")?,
        width: required_i64(shape, txn, "width")?,
        height: required_i64(shape, txn, "height")?,
    })
}

fn required_u32<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> EditResult<u32> {
    let value = required_i64(map, txn, key)?;
    u32::try_from(value).map_err(|_| {
        EditError::InvalidState(format!("{key} value {value} is outside the u32 range"))
    })
}

pub(crate) fn is_connector_geometry(geometry: &str) -> bool {
    matches!(
        geometry,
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
    )
}

pub(crate) fn validate_shape_rect(rect: ShapeRect, allow_zero_axis: bool) -> EditResult<()> {
    validate_coordinate(rect.x)?;
    validate_coordinate(rect.y)?;
    if allow_zero_axis {
        if rect.width < 0 || rect.height < 0 || (rect.width == 0 && rect.height == 0) {
            return Err(EditError::InvalidGeometry(
                "connector width and height must be non-negative with at least one positive"
                    .to_owned(),
            ));
        }
    } else if rect.width <= 0 || rect.height <= 0 {
        return Err(EditError::InvalidGeometry(
            "shape width and height must be positive".to_owned(),
        ));
    }
    validate_coordinate(rect.width)?;
    validate_coordinate(rect.height)
}

fn validate_coordinate(value: i64) -> EditResult<()> {
    if value.unsigned_abs() > MAX_GEOMETRY as u64 {
        return Err(EditError::InvalidGeometry(format!(
            "coordinate {value} exceeds the safe range"
        )));
    }
    Ok(())
}

pub(crate) fn validate_adjustments(adjustments: &BTreeMap<String, f64>) -> EditResult<()> {
    if adjustments.len() > MAX_ADJUSTMENTS {
        return Err(EditError::InvalidAdjustment(format!(
            "at most {MAX_ADJUSTMENTS} values are allowed"
        )));
    }
    for (name, value) in adjustments {
        if !valid_adjustment_name(name) {
            return Err(EditError::InvalidAdjustment(format!(
                "unrecognized guide name {name:?}"
            )));
        }
        if !value.is_finite() {
            return Err(EditError::InvalidAdjustment(format!(
                "guide {name:?} must be finite"
            )));
        }
    }
    Ok(())
}

fn valid_adjustment_name(name: &str) -> bool {
    if name == "adj" {
        return true;
    }
    let Some(index) = name.strip_prefix("adj") else {
        return false;
    };
    index
        .parse::<usize>()
        .ok()
        .filter(|value| value.to_string() == index)
        .is_some_and(|value| (1..=MAX_ADJUSTMENT_INDEX).contains(&value))
}

pub(crate) fn shape_fill(color: Option<&str>) -> EditResult<ShapeFill> {
    Ok(match color {
        Some(color) => ShapeFill {
            fill_type: "solid".to_owned(),
            color: Some(color_value(color)?),
            gradient: None,
            pattern: None,
        },
        None => ShapeFill::named("none"),
    })
}

const PRESET_LINE_DASHES: [&str; 11] = [
    "solid",
    "dot",
    "dash",
    "lgDash",
    "dashDot",
    "lgDashDot",
    "lgDashDotDot",
    "sysDash",
    "sysDot",
    "sysDashDot",
    "sysDashDotDot",
];

const LINE_END_TYPES: [&str; 6] = ["none", "triangle", "stealth", "diamond", "oval", "arrow"];
const LINE_END_SIZES: [&str; 3] = ["sm", "med", "lg"];

fn is_empty_stroke(stroke: &ShapeStroke) -> bool {
    stroke.color.is_none()
        && stroke.width_pt.is_none()
        && stroke.dash.is_none()
        && stroke.head_end.is_none()
        && stroke.tail_end.is_none()
}

fn validate_line_dash(value: &str) -> EditResult<()> {
    if !PRESET_LINE_DASHES.contains(&value) {
        return Err(EditError::InvalidGeometry(format!(
            "unsupported line dash style {value:?}"
        )));
    }
    Ok(())
}

fn validate_line_end(end: &LineEnd) -> EditResult<LineEnd> {
    if !LINE_END_TYPES.contains(&end.end_type.as_str()) {
        return Err(EditError::InvalidGeometry(format!(
            "unsupported line end type {:?}",
            end.end_type
        )));
    }
    if let Some(width) = &end.width
        && !LINE_END_SIZES.contains(&width.as_str())
    {
        return Err(EditError::InvalidGeometry(format!(
            "unsupported line end width {width:?}"
        )));
    }
    if let Some(length) = &end.length
        && !LINE_END_SIZES.contains(&length.as_str())
    {
        return Err(EditError::InvalidGeometry(format!(
            "unsupported line end length {length:?}"
        )));
    }
    if end.end_type == "none" {
        return Ok(LineEnd {
            end_type: "none".to_owned(),
            width: None,
            length: None,
        });
    }
    Ok(LineEnd {
        end_type: end.end_type.clone(),
        width: end.width.clone(),
        length: end.length.clone(),
    })
}

/// The outline a stroke leaves on a shape outlined by `existing`, after checking the stroke.
pub(crate) fn stroked_outline(
    existing: Option<ShapeOutline>,
    stroke: &ShapeStroke,
) -> EditResult<ShapeOutline> {
    let color = stroke.color.as_deref().map(color_value).transpose()?;
    if let Some(width) = stroke.width_pt
        && (!width.is_finite() || !(0.0..=1_000.0).contains(&width))
    {
        return Err(EditError::InvalidGeometry(format!(
            "stroke width {width}pt is outside the safe range"
        )));
    }
    if let Some(dash) = &stroke.dash {
        validate_line_dash(dash)?;
    }
    let head_end = stroke
        .head_end
        .as_ref()
        .map(validate_line_end)
        .transpose()?;
    let tail_end = stroke
        .tail_end
        .as_ref()
        .map(validate_line_end)
        .transpose()?;
    if is_empty_stroke(stroke) {
        return Ok(ShapeOutline::default());
    }
    let mut outline = existing.unwrap_or_default();
    if let Some(color) = color {
        if outline.width.is_none() {
            outline.width = Some(EMU_PER_POINT);
        }
        outline.color = Some(color);
        outline.gradient = None;
    } else if outline.color.is_none() && outline.gradient.is_none() {
        outline.color = Some(color_value("#000000")?);
        if outline.width.is_none() {
            outline.width = Some(EMU_PER_POINT);
        }
    }
    if let Some(width) = stroke.width_pt {
        outline.width = Some(width * EMU_PER_POINT);
    }
    if let Some(dash) = &stroke.dash {
        outline.style = Some(dash.clone());
    }
    if let Some(head_end) = head_end {
        outline.head_end = Some(head_end);
    }
    if let Some(tail_end) = tail_end {
        outline.tail_end = Some(tail_end);
    }
    Ok(outline)
}

fn fill_color(fill: &ShapeFill) -> Option<String> {
    (fill.fill_type != "none")
        .then(|| resolve_color_value_to_hex(fill.color.as_ref()))
        .flatten()
}

fn outline_stroke(outline: &ShapeOutline) -> Option<ShapeStroke> {
    Some(ShapeStroke {
        color: Some(resolve_color_value_to_hex(outline.color.as_ref())?),
        width_pt: outline.width.map(|width| width / EMU_PER_POINT),
        dash: outline.style.clone(),
        head_end: outline
            .head_end
            .as_ref()
            .filter(|end| end.end_type != "none")
            .cloned(),
        tail_end: outline
            .tail_end
            .as_ref()
            .filter(|end| end.end_type != "none")
            .cloned(),
    })
}

fn color_value(color: &str) -> EditResult<ColorValue> {
    let rgb = color.strip_prefix('#').unwrap_or(color);
    if rgb.len() != 6 || !rgb.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(EditError::InvalidGeometry(format!(
            "color {color:?} must be a six-digit hex value"
        )));
    }
    Ok(ColorValue {
        rgb: Some(rgb.to_ascii_uppercase()),
        ..ColorValue::default()
    })
}

fn required_string<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> EditResult<String> {
    map_string(map, txn, key)
        .ok_or_else(|| EditError::InvalidState(format!("missing string {key}")))
}

/// A shape's stored graphic payload as JSON text, shared rather than copied.
pub(crate) fn graphic_json<T: ReadTxn>(txn: &T, shape_id: &str) -> EditResult<Option<Arc<str>>> {
    Ok(match shape_ref(txn, shape_id)?.get(txn, "graphicJson") {
        Some(Out::Any(Any::String(json))) => Some(json),
        _ => None,
    })
}

pub(crate) fn map_string<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<String> {
    map.get(txn, key).and_then(|value| out_string(&value))
}

fn out_string(value: &Out) -> Option<String> {
    match value {
        Out::Any(Any::String(value)) => Some(value.to_string()),
        _ => None,
    }
}

fn required_i64<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> EditResult<i64> {
    let number = map_number(map, txn, key)
        .ok_or_else(|| EditError::InvalidState(format!("missing number {key}")))?;
    if !number.is_finite() || number.fract() != 0.0 || number.abs() > MAX_GEOMETRY as f64 {
        return Err(EditError::InvalidState(format!("invalid integer {key}")));
    }
    Ok(number as i64)
}

pub(crate) fn map_number<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<f64> {
    match map.get(txn, key) {
        Some(Out::Any(Any::Number(value))) if value.is_finite() => Some(value),
        Some(Out::Any(Any::BigInt(value))) => Some(value as f64),
        _ => None,
    }
}

pub(crate) fn map_bool<T: ReadTxn>(map: &MapRef, txn: &T, key: &str) -> Option<bool> {
    match map.get(txn, key) {
        Some(Out::Any(Any::Bool(value))) => Some(value),
        _ => None,
    }
}

fn optional_json<T: DeserializeOwned, R: ReadTxn>(
    map: &MapRef,
    txn: &R,
    key: &str,
) -> EditResult<Option<T>> {
    map_string(map, txn, key)
        .map(|json| {
            serde_json::from_str(&json).map_err(|error| EditError::InvalidState(error.to_string()))
        })
        .transpose()
}

