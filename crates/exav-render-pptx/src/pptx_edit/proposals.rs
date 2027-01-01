// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::yrs::{ReadTxn, Transact};

use crate::pptx_edit::staging::Adoption;
use crate::pptx_edit::{
    CommentSnapshot, DeckSession, DeckSnapshot, EditCtx, EditError, LineDraft, PictureDraft,
    PresetShapeDraft, ShapeDraft, ShapeFill, ShapeRect, ShapeSnapshot, ShapeStroke,
    TableColumnWidth, TableInsertPosition, TextParagraphDraft, TextStyle, TextStylePatch,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ProposalEdit {
    AddTextBox {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        slide_id: String,
        draft: ShapeDraft,
    },
    AddShape {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        slide_id: String,
        draft: PresetShapeDraft,
    },
    AddLine {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        slide_id: String,
        draft: LineDraft,
    },
    AddPicture {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        slide_id: String,
        draft: PictureDraft,
    },
    RemoveShape {
        slide_id: String,
        shape_id: String,
    },
    ReorderShape {
        slide_id: String,
        shape_id: String,
        to: ProposalShapeOrder,
    },
    InsertTableRow {
        slide_id: String,
        shape_id: String,
        index: u32,
        position: TableInsertPosition,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cells: Vec<String>,
    },
    DeleteTableRow {
        slide_id: String,
        shape_id: String,
        index: u32,
    },
    InsertTableColumn {
        slide_id: String,
        shape_id: String,
        index: u32,
        position: TableInsertPosition,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        cells: Vec<String>,
        #[serde(default)]
        width: TableColumnWidth,
    },
    DeleteTableColumn {
        slide_id: String,
        shape_id: String,
        index: u32,
    },
    InsertSlide {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        #[serde(deserialize_with = "required_anchor")]
        after_slide_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        layout_part_path: Option<String>,
    },
    DuplicateSlide {
        #[serde(default, rename = "ref", skip_serializing_if = "Option::is_none")]
        reference: Option<String>,
        slide_id: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_anchor"
        )]
        after_slide_id: Option<Option<String>>,
    },
    DeleteSlide {
        slide_id: String,
    },
    MoveSlide {
        slide_id: String,
        #[serde(deserialize_with = "required_anchor")]
        after_slide_id: Option<String>,
    },
    ReplaceText {
        story_id: String,
        start: u32,
        end: u32,
        text: String,
        #[serde(default)]
        style: Option<TextStyle>,
    },
    FormatText {
        story_id: String,
        start: u32,
        end: u32,
        patch: TextStylePatch,
    },
    SetParagraphAlignment {
        story_id: String,
        start: u32,
        end: u32,
        alignment: Option<String>,
    },
    SetStoryParagraphs {
        story_id: String,
        paragraphs: Vec<TextParagraphDraft>,
    },
    SetShapeRect {
        slide_id: String,
        shape_id: String,
        rect: ShapeRect,
    },
    SetShapeFill {
        slide_id: String,
        shape_id: String,
        color: Option<String>,
    },
    SetShapeStroke {
        slide_id: String,
        shape_id: String,
        stroke: ShapeStroke,
    },
    SetShapeAdjust {
        slide_id: String,
        shape_id: String,
        adjustments: BTreeMap<String, f64>,
    },
    SetSlideLayout {
        slide_id: String,
        layout_part_path: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mapping: Vec<(String, u32)>,
    },
    SetSlideBackground {
        slide_id: String,
        #[serde(deserialize_with = "required_background")]
        background: Option<ShapeFill>,
    },
    SetSlideNotes {
        slide_id: String,
        text: String,
    },
}

fn required_background<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ShapeFill>, D::Error> {
    Option::<ShapeFill>::deserialize(deserializer)
}

fn required_anchor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

fn present_anchor<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

fn present_index<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Option<usize>>, D::Error> {
    Option::<usize>::deserialize(deserializer).map(Some)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalChangeKind {
    Content,
    Inserted,
    Deleted,
    Moved,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalShapeOrder {
    Front,
    Back,
    Forward,
    Backward,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalStripStatus {
    Unchanged,
    Changed,
    Inserted,
    Deleted,
    Moved,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalStripEntry {
    pub slide_id: String,
    pub status: ProposalStripStatus,
    pub live_index: Option<usize>,
    pub preview_index: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalRequest {
    pub agent_id: String,
    pub note: Option<String>,
    pub edits: Vec<ProposalEdit>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ProposalChangeKind>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_index"
    )]
    pub before_index: Option<Option<usize>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_index"
    )]
    pub after_index: Option<Option<usize>>,
    pub slide_id: String,
    pub shape_id: Option<String>,
    pub before: Option<ShapeSnapshot>,
    pub after: Option<ShapeSnapshot>,
    pub old_text: String,
    pub new_text: String,
}

impl ProposalChange {
    pub(crate) fn key(&self) -> String {
        self.shape_id
            .clone()
            .unwrap_or_else(|| self.slide_id.clone())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Proposal {
    pub id: String,
    pub agent_id: String,
    pub note: Option<String>,
    pub edits: Vec<ProposalEdit>,
    pub changes: Vec<ProposalChange>,
    pub stale_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub refs: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalAcceptance {
    pub proposal_id: String,
    pub applied: bool,
    pub snapshot: DeckSnapshot,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProposalPreview {
    pub proposal: Proposal,
    pub snapshot: DeckSnapshot,
}

#[derive(Debug, thiserror::Error)]
pub enum ProposalError {
    #[error("no proposal {0}")]
    NotFound(String),
    #[error("stale proposal targets: {0:?}")]
    Stale(Vec<String>),
    #[error("invalid proposal: {0}")]
    Invalid(String),
    #[error(
        "proposalPictureMediaTooLarge: picture media exceeds {limit_bytes} decoded bytes ({total_bytes} bytes)"
    )]
    PictureMediaTooLarge {
        total_bytes: usize,
        limit_bytes: usize,
    },
    #[error(transparent)]
    Edit(#[from] EditError),
}

pub type ProposalResult<T> = Result<T, ProposalError>;

#[derive(Default)]
pub(crate) struct ProposalStore {
    next_id: u64,
    pending: Vec<Proposal>,
    baselines: HashMap<String, ProposalBaseline>,
    /// Memoized previews of pending proposals, keyed on proposal id and the
    /// doc's epoch; a preview is a pure function of the proposal's edits and
    /// the doc state.
    pub(crate) previews: HashMap<String, (u64, ProposalPreview)>,
}

struct ProposalBaseline {
    snapshot: DeckSnapshot,
    edits: Vec<ProposalEdit>,
}

impl ProposalStore {
    pub(crate) fn counters(&self) -> (u64, usize) {
        (self.next_id, self.pending.len())
    }

}

impl DeckSession {
    pub fn proposals(&self) -> ProposalResult<Vec<Proposal>> {
        let snapshot = self.snapshot()?;
        Ok(self
            .proposals
            .borrow()
            .pending
            .iter()
            .map(|proposal| {
                let mut proposal = proposal.clone();
                proposal.stale_targets = self.proposal_stale_targets(&snapshot, &proposal);
                proposal
            })
            .collect())
    }

    fn proposal_stale_targets(&self, snapshot: &DeckSnapshot, proposal: &Proposal) -> Vec<String> {
        let store = self.proposals.borrow();
        let Some(baseline) = store.baselines.get(&proposal.id) else {
            return Vec::new();
        };
        stale_targets(snapshot, baseline, &self.package)
    }

}

pub(crate) fn inherited_style(story: &crate::pptx_edit::StorySnapshot, at: u32) -> TextStyle {
    let mut offset = 0;
    let mut previous = TextStyle::default();
    for paragraph in &story.paragraphs {
        for run in &paragraph.runs {
            offset += run.text.encode_utf16().count() as u32;
            if at < offset {
                return run.style.clone();
            }
            previous = run.style.clone();
        }
        if at == offset {
            return previous;
        }
        offset += 1;
    }
    previous
}

fn find_shape<'a>(shapes: &'a [ShapeSnapshot], id: &str) -> Option<&'a ShapeSnapshot> {
    shapes.iter().find_map(|shape| {
        if shape.id == id {
            Some(shape)
        } else {
            find_shape(&shape.children, id)
        }
    })
}

fn find_story_shape<'a>(shapes: &'a [ShapeSnapshot], id: &str) -> Option<&'a ShapeSnapshot> {
    shapes.iter().find_map(|shape| {
        if shape.text_stories.iter().any(|story| story.id == id) {
            Some(shape)
        } else {
            find_story_shape(&shape.children, id)
        }
    })
}

pub(crate) fn shape_text(shape: &ShapeSnapshot) -> String {
    shape
        .text_stories
        .iter()
        .map(|story| story.plain_text())
        .collect::<Vec<_>>()
        .join("\n")
}

fn target(
    snapshot: &DeckSnapshot,
    edit: &ProposalEdit,
) -> Result<(String, Option<String>), EditError> {
    match edit {
        ProposalEdit::InsertSlide { .. }
        | ProposalEdit::DuplicateSlide { .. }
        | ProposalEdit::DeleteSlide { .. }
        | ProposalEdit::MoveSlide { .. } => Err(EditError::InvalidState(
            "structural edit requires proposal resolution".into(),
        )),
        ProposalEdit::ReplaceText { story_id, .. }
        | ProposalEdit::FormatText { story_id, .. }
        | ProposalEdit::SetStoryParagraphs { story_id, .. }
        | ProposalEdit::SetParagraphAlignment { story_id, .. } => snapshot
            .slides
            .iter()
            .find_map(|slide| {
                find_story_shape(&slide.shapes, story_id)
                    .map(|shape| (slide.id.clone(), Some(shape.id.clone())))
            })
            .ok_or_else(|| EditError::StoryNotFound(story_id.clone())),
        ProposalEdit::ReorderShape {
            slide_id, shape_id, ..
        }
        | ProposalEdit::InsertTableRow {
            slide_id, shape_id, ..
        }
        | ProposalEdit::DeleteTableRow {
            slide_id, shape_id, ..
        }
        | ProposalEdit::InsertTableColumn {
            slide_id, shape_id, ..
        }
        | ProposalEdit::DeleteTableColumn {
            slide_id, shape_id, ..
        }
        | ProposalEdit::RemoveShape { slide_id, shape_id }
        | ProposalEdit::SetShapeRect {
            slide_id, shape_id, ..
        }
        | ProposalEdit::SetShapeFill {
            slide_id, shape_id, ..
        }
        | ProposalEdit::SetShapeStroke {
            slide_id, shape_id, ..
        }
        | ProposalEdit::SetShapeAdjust {
            slide_id, shape_id, ..
        } => Ok((slide_id.clone(), Some(shape_id.clone()))),
        ProposalEdit::AddTextBox { slide_id, .. }
        | ProposalEdit::AddShape { slide_id, .. }
        | ProposalEdit::AddLine { slide_id, .. }
        | ProposalEdit::AddPicture { slide_id, .. }
        | ProposalEdit::SetSlideNotes { slide_id, .. }
        | ProposalEdit::SetSlideLayout { slide_id, .. }
        | ProposalEdit::SetSlideBackground { slide_id, .. } => Ok((slide_id.clone(), None)),
    }
}

fn capture(
    snapshot: &DeckSnapshot,
    slide_id: &str,
    shape_id: Option<&str>,
) -> Result<(Option<ShapeSnapshot>, String), EditError> {
    let slide = snapshot
        .slides
        .iter()
        .find(|slide| slide.id == slide_id)
        .ok_or_else(|| EditError::SlideNotFound(slide_id.to_owned()))?;
    match shape_id {
        Some(id) => {
            let shape = find_shape(&slide.shapes, id)
                .ok_or_else(|| EditError::ShapeNotFound(id.to_owned()))?;
            Ok((Some(shape.clone()), shape_text(shape)))
        }
        None => Ok((None, slide.notes.clone())),
    }
}

fn effective_background(
    package: &crate::pptx_parse::PptxPackage,
    slide: &crate::pptx_edit::SlideSnapshot,
) -> serde_json::Value {
    let parents = crate::pptx_edit::paragraph::SlideParents::resolve(
        package,
        slide.source_part_path.as_deref(),
        slide.layout_part_path.as_deref(),
    );
    let theme = crate::pptx_parse::slide_theme(
        package,
        slide.source_part_path.as_deref(),
        slide.layout_part_path.as_deref(),
    );
    let theme_part = parents
        .master
        .and_then(|master| master.theme_part_path.as_deref())
        .and_then(|path| package.themes.iter().find(|part| part.part_path == path))
        .or_else(|| package.themes.first());
    let own = if slide.background_edited {
        Some((slide.background.as_ref(), None, None))
    } else {
        parents.slide.map(|source| {
            (
                source.background.as_ref(),
                source.background_picture.as_deref(),
                source.background_reference.as_ref(),
            )
        })
    };
    let sources = [
        own,
        parents.layout.map(|layout| {
            (
                layout.background.as_ref(),
                layout.background_picture.as_deref(),
                layout.background_reference.as_ref(),
            )
        }),
        parents.master.map(|master| {
            (
                master.background.as_ref(),
                master.background_picture.as_deref(),
                master.background_reference.as_ref(),
            )
        }),
    ];
    let Some((fill, picture, reference)) =
        sources
            .into_iter()
            .flatten()
            .find(|(fill, picture, reference)| {
                fill.is_some() || picture.is_some() || reference.is_some()
            })
    else {
        return serde_json::Value::Null;
    };
    let resolved = reference.map(|reference| {
        exav_render_ooxml::ooxml_drawingml::style_fill(
            &theme_part
                .map(|part| part.format_scheme.clone())
                .unwrap_or_default(),
            reference,
            &theme,
        )
    });
    let fill = resolved.as_ref().or(fill);
    let picture = picture.or_else(|| {
        let index = reference?.index.checked_sub(1001)?;
        theme_part?
            .background_pictures
            .get(index as usize)?
            .as_ref()
    });
    let color = |value: &crate::pptx_edit::ColorValue| {
        exav_render_ooxml::ooxml_drawingml::resolve_color_value_to_rgba_hex(Some(value), Some(&theme))
    };
    serde_json::json!({
        "type": fill.map(|fill| &fill.fill_type),
        "color": fill.and_then(|fill| fill.color.as_ref()).and_then(color),
        "gradient": fill.and_then(|fill| fill.gradient.as_ref()).map(|gradient| serde_json::json!({
            "type": gradient.gradient_type,
            "angle": gradient.angle,
            "stops": gradient.stops.iter().map(|stop| (stop.position, color(&stop.color))).collect::<Vec<_>>(),
        })),
        "picture": picture,
    })
}

fn slide_comments<'a>(snapshot: &'a DeckSnapshot, slide_id: &str) -> Vec<&'a CommentSnapshot> {
    snapshot
        .comments
        .iter()
        .filter(|comment| comment.slide_id == slide_id)
        .collect()
}

fn stale_targets(
    snapshot: &DeckSnapshot,
    baseline: &ProposalBaseline,
    package: &crate::pptx_parse::PptxPackage,
) -> Vec<String> {
    let original = |id: &str| baseline.snapshot.slides.iter().find(|slide| slide.id == id);
    let live = |id: &str| snapshot.slides.iter().find(|slide| slide.id == id);
    let mut stale = BTreeSet::new();
    for edit in &baseline.edits {
        if let ProposalEdit::ReorderShape {
            slide_id, shape_id, ..
        } = edit
            && let Some(before) = original(slide_id)
            && live(slide_id).map(|slide| {
                slide
                    .shapes
                    .iter()
                    .map(|shape| &shape.id)
                    .collect::<Vec<_>>()
            }) != Some(
                before
                    .shapes
                    .iter()
                    .map(|shape| &shape.id)
                    .collect::<Vec<_>>(),
            )
        {
            stale.insert(shape_id.clone());
        }
        if matches!(
            edit,
            ProposalEdit::AddTextBox { .. }
                | ProposalEdit::AddShape { .. }
                | ProposalEdit::AddLine { .. }
                | ProposalEdit::AddPicture { .. }
                | ProposalEdit::SetSlideLayout { .. }
                | ProposalEdit::SetSlideBackground { .. }
        ) {
            continue;
        }
        if let Ok((slide_id, shape_id)) = target(&baseline.snapshot, edit)
            && capture(&baseline.snapshot, &slide_id, shape_id.as_deref()).is_ok()
            && capture(snapshot, &slide_id, shape_id.as_deref()).ok()
                != capture(&baseline.snapshot, &slide_id, shape_id.as_deref()).ok()
        {
            stale.insert(shape_id.unwrap_or(slide_id));
        }
    }
    for edit in &baseline.edits {
        let (source, anchor, fingerprint) = match edit {
            ProposalEdit::InsertSlide { after_slide_id, .. } => {
                (None, after_slide_id.as_deref(), false)
            }
            ProposalEdit::DuplicateSlide {
                slide_id,
                after_slide_id,
                ..
            } => (
                Some(slide_id.as_str()),
                after_slide_id
                    .as_ref()
                    .map_or(Some(slide_id.as_str()), |id| id.as_deref()),
                true,
            ),
            ProposalEdit::SetSlideBackground { slide_id, .. } => {
                if let Some(before) = original(slide_id)
                    && live(slide_id).map(|slide| effective_background(package, slide))
                        != Some(effective_background(package, before))
                {
                    stale.insert(slide_id.clone());
                }
                continue;
            }
            ProposalEdit::DeleteSlide { slide_id } => {
                if original(slide_id).is_some()
                    && slide_comments(snapshot, slide_id)
                        != slide_comments(&baseline.snapshot, slide_id)
                {
                    stale.insert(slide_id.clone());
                }
                (Some(slide_id.as_str()), None, true)
            }
            ProposalEdit::SetSlideLayout { slide_id, .. } => (Some(slide_id.as_str()), None, true),
            ProposalEdit::AddTextBox { slide_id, .. }
            | ProposalEdit::AddShape { slide_id, .. }
            | ProposalEdit::AddLine { slide_id, .. }
            | ProposalEdit::AddPicture { slide_id, .. } => (Some(slide_id.as_str()), None, false),
            ProposalEdit::MoveSlide {
                slide_id,
                after_slide_id,
            } => (Some(slide_id.as_str()), after_slide_id.as_deref(), false),
            _ => continue,
        };
        if let Some(id) = source
            && let Some(before) = original(id)
            && (live(id).is_none() || (fingerprint && live(id) != Some(before)))
        {
            stale.insert(id.to_owned());
        }
        if let Some(id) = anchor
            && original(id).is_some()
            && live(id).is_none()
        {
            stale.insert(id.to_owned());
        }
    }
    stale.into_iter().collect()
}

