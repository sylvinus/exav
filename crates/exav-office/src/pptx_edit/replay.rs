// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;

use base64::Engine as _;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::pptx_edit::peer::{PeerError, PeerOpening};
use crate::pptx_edit::{
    CommentFlavor, DeckSession, EditCtx, EditRequest, LineDraft, PictureDraft, PresetShapeDraft,
    ProposalEdit, ProposalRequest, ShapeDraft, ShapeRect, ShapeStroke, TextStyle, TextStylePatch,
};

const MAX_SAFE_INTEGER: u64 = (1_u64 << 53) - 1;

#[derive(Default)]
pub(crate) struct ReplayState {
    pub ready: bool,
    pub opening: Option<PeerOpening>,
    pub sequence: u64,
    revision: u64,
    failed: bool,
    applying: bool,
}

impl ReplayState {
    pub(crate) fn can_capture(&self) -> bool {
        self.opening.is_none() && self.sequence == 0 && !self.failed && !self.applying
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    sequence: u64,
    base_version: String,
    op: WireOp,
    #[serde(default)]
    expected_outcome: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WireOp {
    method: String,
    args: Vec<Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Reply {
    sequence: u64,
    revision: u64,
    version: String,
    engine_version: String,
    consumed: bool,
    outcome: Value,
}

enum Op {
    InsertText(String, u32, String, TextStyle),
    DeleteText(String, u32, u32),
    FormatText(String, u32, u32, TextStylePatch),
    InsertParagraphBreak(String, u32),
    SetParagraphAlignment(String, u32, u32, Option<String>),
    SetStoryParagraphs(String, Vec<crate::pptx_edit::TextParagraphDraft>),
    InsertTableRow(String, String, u32, crate::pptx_edit::TableInsertPosition, Vec<String>),
    DeleteTableRow(String, String, u32),
    InsertTableColumn(
        String,
        String,
        u32,
        crate::pptx_edit::TableInsertPosition,
        Vec<String>,
        crate::pptx_edit::TableColumnWidth,
    ),
    DeleteTableColumn(String, String, u32),
    InsertSlide(u32, Option<String>, bool),
    DuplicateSlide(String, u32),
    DeleteSlide(String),
    MoveSlide(String, u32),
    SetSlideNotes(String, String),
    SetSlideLayout(String, String, Vec<(String, u32)>),
    AddTextBox(String, ShapeDraft),
    AddShape(String, PresetShapeDraft),
    AddLine(String, Box<LineDraft>),
    AddPicture(String, PictureDraft),
    RemoveShape(String, String),
    MoveShape(String, String, i64, i64),
    ResizeShape(String, String, i64, i64),
    SetShapeRect(String, String, ShapeRect),
    SetShapeFill(String, String, Option<String>),
    SetShapeStroke(String, String, ShapeStroke),
    SetShapeAdjust(String, String, BTreeMap<String, f64>),
    BringShapeToFront(String, String),
    SendShapeToBack(String, String),
    BringShapeForward(String, String),
    SendShapeBackward(String, String),
    AddComment(String, CommentDraft),
    ReplyToComment(String, ReplyDraft),
    SetCommentStatus(String, bool),
    SetCommentPosition(String, Position),
    RemoveComment(String),
    SetCommentFlavor(CommentFlavor),
    Propose(ProposalRequest),
    AcceptProposal(String, bool),
    RejectProposal(String),
    ApplyEdits(EditRequest),
    AddUndoBoundary,
    Undo,
    Redo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CommentDraft {
    author: String,
    #[serde(default)]
    initials: String,
    text: String,
    created: String,
    #[serde(default)]
    x_emu: i64,
    #[serde(default)]
    y_emu: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReplyDraft {
    author: String,
    #[serde(default)]
    initials: String,
    text: String,
    created: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Position {
    x_emu: i64,
    y_emu: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PictureJson {
    name: String,
    rect: ShapeRect,
    content_type: String,
    media_base64: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptOptions {
    #[serde(default)]
    force: bool,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InsertSlideOptions {
    #[serde(default)]
    instantiate_placeholders: bool,
}

fn tuple<T: DeserializeOwned>(args: Vec<Value>, min: usize, max: usize) -> Result<T, PeerError> {
    if args.len() < min || args.len() > max {
        return Err(PeerError::new("arguments", "wrong argument tuple length"));
    }
    let mut args = args;
    args.resize(max, Value::Null);
    Ok(serde_json::from_value(Value::Array(args))?)
}

fn validate_numbers(value: &Value, field: &str) -> Result<(), PeerError> {
    match value {
        Value::Number(number) => {
            let finite = number.as_f64().is_some_and(f64::is_finite);
            let integer_field = matches!(field, "x" | "y" | "width" | "height" | "xEmu" | "yEmu");
            if !finite
                || (integer_field
                    && !number
                        .as_i64()
                        .is_some_and(|n| n.unsigned_abs() <= MAX_SAFE_INTEGER))
            {
                return Err(PeerError::new(
                    "arguments",
                    format!("invalid numeric {field}"),
                ));
            }
        }
        Value::Array(array) => {
            for value in array {
                validate_numbers(value, field)?;
            }
        }
        Value::Object(object) => {
            for (field, value) in object {
                validate_numbers(value, field)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn canonical_numbers(value: &mut Value) {
    match value {
        Value::Number(number) if number.is_f64() => {
            let float = number.as_f64().unwrap_or(f64::NAN);
            if float.fract() == 0.0 && float >= -(2_f64.powi(63)) && float < 2_f64.powi(63) {
                *value = Value::from(float as i64);
            } else if float.fract() == 0.0 && float >= 0.0 && float < 2_f64.powi(64) {
                *value = Value::from(float as u64);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(canonical_numbers),
        Value::Object(object) => object.values_mut().for_each(canonical_numbers),
        _ => {}
    }
}

fn fields(value: &Value, allowed: &[&str]) -> Result<(), PeerError> {
    let object = value
        .as_object()
        .ok_or_else(|| PeerError::new("arguments", "expected an object"))?;
    if object
        .keys()
        .any(|field| !allowed.contains(&field.as_str()))
    {
        return Err(PeerError::new("arguments", "unknown nested argument field"));
    }
    Ok(())
}

fn validate_stroke_fields(value: &Value) -> Result<(), PeerError> {
    fields(value, &["color", "widthPt", "dash", "headEnd", "tailEnd"])?;
    for key in ["headEnd", "tailEnd"] {
        if let Some(end) = value.get(key)
            && !end.is_null()
        {
            fields(end, &["type", "width", "length"])?;
        }
    }
    Ok(())
}

fn validate_nested(value: &Value) -> Result<(), PeerError> {
    match value {
        Value::Array(values) => {
            for value in values {
                validate_nested(value)?;
            }
        }
        Value::Object(object) => {
            for (key, value) in object {
                if !value.is_null() {
                    match key.as_str() {
                        "style" => fields(
                            value,
                            &[
                                "bold",
                                "italic",
                                "fontSizePt",
                                "color",
                                "fontFamily",
                                "underline",
                                "strike",
                                "spacingPt",
                                "baselinePct",
                                "caps",
                            ],
                        )?,
                        "patch" => fields(
                            value,
                            &[
                                "bold",
                                "italic",
                                "fontSizePt",
                                "color",
                                "fontFamily",
                                "underline",
                                "strike",
                                "spacingPt",
                                "baselinePct",
                            ],
                        )?,
                        "rect" => fields(value, &["x", "y", "width", "height"])?,
                        "from" | "to" if value.is_object() => fields(value, &["x", "y"])?,
                        "stroke" => validate_stroke_fields(value)?,
                        "textInsets" => fields(value, &["left", "top", "right", "bottom"])?,
                        _ => {}
                    }
                }
                validate_nested(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

impl WireOp {
    fn parse(self) -> Result<Op, PeerError> {
        validate_numbers(&Value::Array(self.args.clone()), "")?;
        validate_nested(&Value::Array(self.args.clone()))?;
        match self.method.as_str() {
            "insertText" if self.args.get(3).is_some_and(|value| !value.is_null()) => fields(
                &self.args[3],
                &[
                    "bold",
                    "italic",
                    "fontSizePt",
                    "color",
                    "fontFamily",
                    "underline",
                    "strike",
                    "spacingPt",
                    "baselinePct",
                    "caps",
                ],
            )?,
            "formatText" if self.args.len() >= 4 => fields(
                &self.args[3],
                &[
                    "bold",
                    "italic",
                    "fontSizePt",
                    "color",
                    "fontFamily",
                    "underline",
                    "strike",
                    "spacingPt",
                    "baselinePct",
                ],
            )?,
            "addTextBox" if self.args.len() >= 2 => fields(
                &self.args[1],
                &["name", "rect", "text", "style", "autofit", "textInsets"],
            )?,
            "addShape" if self.args.len() >= 2 => {
                fields(&self.args[1], &["name", "geometry", "rect", "fill"])?
            }
            "addLine" if self.args.len() >= 2 => {
                fields(&self.args[1], &["name", "from", "to", "geometry", "stroke"])?;
                if let Some(from) = self.args[1].get("from") {
                    fields(from, &["x", "y"])?;
                }
                if let Some(to) = self.args[1].get("to") {
                    fields(to, &["x", "y"])?;
                }
                if let Some(stroke) = self.args[1].get("stroke")
                    && !stroke.is_null()
                {
                    validate_stroke_fields(stroke)?;
                }
            }
            "setShapeRect" if self.args.len() >= 3 => {
                fields(&self.args[2], &["x", "y", "width", "height"])?
            }
            "setShapeStroke" if self.args.len() >= 3 => validate_stroke_fields(&self.args[2])?,
            "insertSlide" if self.args.get(2).is_some_and(|value| !value.is_null()) => {
                fields(&self.args[2], &["instantiatePlaceholders"])?
            }
            _ => {}
        }
        let a = self.args;
        Ok(match self.method.as_str() {
            "insertText" => {
                let (id, at, text, style): (String, u32, String, Option<TextStyle>) =
                    tuple(a, 3, 4)?;
                Op::InsertText(id, at, text, style.unwrap_or_default())
            }
            "deleteText" => {
                let (id, start, end) = tuple(a, 3, 3)?;
                Op::DeleteText(id, start, end)
            }
            "formatText" => {
                let (id, start, end, patch) = tuple(a, 4, 4)?;
                Op::FormatText(id, start, end, patch)
            }
            "insertParagraphBreak" => {
                let (id, at) = tuple(a, 2, 2)?;
                Op::InsertParagraphBreak(id, at)
            }
            "setParagraphAlignment" => {
                let (id, start, end, align) = tuple(a, 4, 4)?;
                Op::SetParagraphAlignment(id, start, end, align)
            }
            "setStoryParagraphs" => {
                let (id, paragraphs) = tuple(a, 2, 2)?;
                Op::SetStoryParagraphs(id, paragraphs)
            }
            "insertTableRow" => {
                let (slide, shape, index, position, cells): (
                    String,
                    String,
                    u32,
                    crate::pptx_edit::TableInsertPosition,
                    Option<Vec<String>>,
                ) = tuple(a, 4, 5)?;
                Op::InsertTableRow(slide, shape, index, position, cells.unwrap_or_default())
            }
            "deleteTableRow" => {
                let (slide, shape, index) = tuple(a, 3, 3)?;
                Op::DeleteTableRow(slide, shape, index)
            }
            "insertTableColumn" => {
                let (slide, shape, index, position, cells, width): (
                    String,
                    String,
                    u32,
                    crate::pptx_edit::TableInsertPosition,
                    Option<Vec<String>>,
                    Option<crate::pptx_edit::TableColumnWidth>,
                ) = tuple(a, 4, 6)?;
                Op::InsertTableColumn(
                    slide,
                    shape,
                    index,
                    position,
                    cells.unwrap_or_default(),
                    width.unwrap_or_default(),
                )
            }
            "deleteTableColumn" => {
                let (slide, shape, index) = tuple(a, 3, 3)?;
                Op::DeleteTableColumn(slide, shape, index)
            }
            "insertSlide" => {
                let (index, layout, options): (u32, Option<String>, Option<InsertSlideOptions>) =
                    tuple(a, 1, 3)?;
                Op::InsertSlide(
                    index,
                    layout,
                    options.unwrap_or_default().instantiate_placeholders,
                )
            }
            "duplicateSlide" => {
                let (id, index) = tuple(a, 2, 2)?;
                Op::DuplicateSlide(id, index)
            }
            "deleteSlide" => {
                let (id,) = tuple(a, 1, 1)?;
                Op::DeleteSlide(id)
            }
            "moveSlide" => {
                let (id, index) = tuple(a, 2, 2)?;
                Op::MoveSlide(id, index)
            }
            "setSlideLayout" => {
                let (id, layout, mapping): (String, String, Option<Vec<(String, String)>>) =
                    tuple(a, 2, 3)?;
                let mapping = mapping
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(shape, target)| {
                        if target.is_empty() || !target.bytes().all(|byte| byte.is_ascii_digit()) {
                            return Err(PeerError::new(
                                "arguments",
                                "invalid layout placeholder ID",
                            ));
                        }
                        target
                            .parse::<u32>()
                            .map(|id| (shape, id))
                            .map_err(|error| PeerError::new("arguments", error))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Op::SetSlideLayout(id, layout, mapping)
            }
            "setSlideNotes" => {
                let (id, text) = tuple(a, 2, 2)?;
                Op::SetSlideNotes(id, text)
            }
            "addTextBox" => {
                let (id, draft) = tuple(a, 2, 2)?;
                Op::AddTextBox(id, draft)
            }
            "addShape" => {
                let (id, draft) = tuple(a, 2, 2)?;
                Op::AddShape(id, draft)
            }
            "addLine" => {
                let (id, draft) = tuple(a, 2, 2)?;
                Op::AddLine(id, Box::new(draft))
            }
            "addPicture" => {
                let (id, draft): (String, PictureJson) = tuple(a, 2, 2)?;
                let media_bytes = base64::engine::general_purpose::STANDARD
                    .decode(&draft.media_base64)
                    .map_err(|error| PeerError::new("arguments", error))?;
                if media_bytes.len() > 8 * 1024 * 1024 {
                    return Err(PeerError::new("arguments", "image exceeds engine limit"));
                }
                Op::AddPicture(
                    id,
                    PictureDraft {
                        name: draft.name,
                        rect: draft.rect,
                        content_type: draft.content_type,
                        media_bytes,
                    },
                )
            }
            "removeShape" => {
                let (slide, shape) = tuple(a, 2, 2)?;
                Op::RemoveShape(slide, shape)
            }
            "moveShape" => {
                let (slide, shape, x, y) = tuple(a, 4, 4)?;
                Op::MoveShape(slide, shape, x, y)
            }
            "resizeShape" => {
                let (slide, shape, w, h) = tuple(a, 4, 4)?;
                Op::ResizeShape(slide, shape, w, h)
            }
            "setShapeRect" => {
                let (slide, shape, rect) = tuple(a, 3, 3)?;
                Op::SetShapeRect(slide, shape, rect)
            }
            "setShapeFill" => {
                let (slide, shape, color) = tuple(a, 3, 3)?;
                Op::SetShapeFill(slide, shape, color)
            }
            "setShapeStroke" => {
                let (slide, shape, stroke) = tuple(a, 3, 3)?;
                Op::SetShapeStroke(slide, shape, stroke)
            }
            "setShapeAdjust" => {
                let (slide, shape, adj) = tuple(a, 3, 3)?;
                Op::SetShapeAdjust(slide, shape, adj)
            }
            "bringShapeToFront" => {
                let (slide, shape) = tuple(a, 2, 2)?;
                Op::BringShapeToFront(slide, shape)
            }
            "sendShapeToBack" => {
                let (slide, shape) = tuple(a, 2, 2)?;
                Op::SendShapeToBack(slide, shape)
            }
            "bringShapeForward" => {
                let (slide, shape) = tuple(a, 2, 2)?;
                Op::BringShapeForward(slide, shape)
            }
            "sendShapeBackward" => {
                let (slide, shape) = tuple(a, 2, 2)?;
                Op::SendShapeBackward(slide, shape)
            }
            "addComment" => {
                let (slide, draft) = tuple(a, 2, 2)?;
                Op::AddComment(slide, draft)
            }
            "replyToComment" => {
                let (id, draft) = tuple(a, 2, 2)?;
                Op::ReplyToComment(id, draft)
            }
            "setCommentStatus" => {
                let (id, resolved) = tuple(a, 2, 2)?;
                Op::SetCommentStatus(id, resolved)
            }
            "setCommentPosition" => {
                let (id, pos) = tuple(a, 2, 2)?;
                Op::SetCommentPosition(id, pos)
            }
            "removeComment" => {
                let (id,) = tuple(a, 1, 1)?;
                Op::RemoveComment(id)
            }
            "setCommentFlavor" => {
                let (flavor,) = tuple(a, 1, 1)?;
                Op::SetCommentFlavor(flavor)
            }
            "propose" => {
                let (agent_id, note, edits): (String, Option<String>, Vec<ProposalEdit>) =
                    tuple(a, 3, 3)?;
                Op::Propose(ProposalRequest {
                    agent_id,
                    note,
                    edits,
                })
            }
            "acceptProposal" => {
                let (id, options): (String, Option<AcceptOptions>) = tuple(a, 1, 2)?;
                Op::AcceptProposal(id, options.unwrap_or_default().force)
            }
            "rejectProposal" => {
                let (id,) = tuple(a, 1, 1)?;
                Op::RejectProposal(id)
            }
            "applyEdits" => {
                let (request,) = tuple(a, 1, 1)?;
                Op::ApplyEdits(request)
            }
            "addUndoBoundary" | "undo" | "redo" => {
                if !a.is_empty() {
                    return Err(PeerError::new("arguments", "history takes no arguments"));
                }
                match self.method.as_str() {
                    "undo" => Op::Undo,
                    "redo" => Op::Redo,
                    _ => Op::AddUndoBoundary,
                }
            }
            _ => return Err(PeerError::new("method", "unsupported replay method")),
        })
    }
}

fn value<T: Serialize>(receipt: T) -> Result<Value, PeerError> {
    Ok(serde_json::to_value(receipt)?)
}

impl Op {
    fn dispatch(&self, session: &DeckSession) -> Result<Value, PeerError> {
        let ctx = EditCtx::local("host");
        match self {
            Self::InsertText(id, at, text, style) => {
                value(session.insert_text(&ctx, id, *at, text, style)?)
            }
            Self::DeleteText(id, start, end) => value(session.delete_text(&ctx, id, *start, *end)?),
            Self::FormatText(id, start, end, patch) => {
                value(session.format_text(&ctx, id, *start, *end, patch)?)
            }
            Self::InsertParagraphBreak(id, at) => {
                value(session.insert_paragraph_break(&ctx, id, *at)?)
            }
            Self::SetParagraphAlignment(id, start, end, align) => {
                value(session.set_paragraph_alignment(&ctx, id, *start, *end, align.as_deref())?)
            }
            Self::SetStoryParagraphs(id, paragraphs) => {
                value(session.set_story_paragraphs(&ctx, id, paragraphs)?)
            }
            Self::InsertTableRow(slide, shape, index, position, cells) => {
                value(session.insert_table_row(&ctx, slide, shape, *index, *position, cells)?)
            }
            Self::DeleteTableRow(slide, shape, index) => {
                value(session.delete_table_row(&ctx, slide, shape, *index)?)
            }
            Self::InsertTableColumn(slide, shape, index, position, cells, width) => {
                value(session.insert_table_column_with_width(
                    &ctx, slide, shape, *index, *position, cells, *width,
                )?)
            }
            Self::DeleteTableColumn(slide, shape, index) => {
                value(session.delete_table_column(&ctx, slide, shape, *index)?)
            }
            Self::InsertSlide(at, layout, instantiate_placeholders) => {
                if *instantiate_placeholders {
                    value(session.insert_slide_with_placeholders(&ctx, *at, layout.as_deref())?)
                } else {
                    value(session.insert_slide(&ctx, *at, layout.as_deref())?)
                }
            }
            Self::DuplicateSlide(id, at) => value(session.duplicate_slide(&ctx, id, *at)?),
            Self::DeleteSlide(id) => value(session.delete_slide(&ctx, id)?),
            Self::MoveSlide(id, at) => value(session.move_slide(&ctx, id, *at)?),
            Self::SetSlideLayout(id, layout, mapping) => {
                session.set_slide_layout(&ctx, id, layout, mapping)?;
                Ok(Value::Null)
            }
            Self::SetSlideNotes(id, text) => {
                session.set_slide_notes(&ctx, id, text)?;
                Ok(Value::Null)
            }
            Self::AddTextBox(id, draft) => value(session.add_text_box(&ctx, id, draft)?),
            Self::AddShape(id, draft) => value(session.add_shape(&ctx, id, draft)?),
            Self::AddLine(id, draft) => value(session.add_line(&ctx, id, draft)?),
            Self::AddPicture(id, draft) => value(session.add_picture(&ctx, id, draft)?),
            Self::RemoveShape(slide, shape) => value(session.remove_shape(&ctx, slide, shape)?),
            Self::MoveShape(slide, shape, x, y) => {
                value(session.move_shape(&ctx, slide, shape, *x, *y)?)
            }
            Self::ResizeShape(slide, shape, w, h) => {
                value(session.resize_shape(&ctx, slide, shape, *w, *h)?)
            }
            Self::SetShapeRect(slide, shape, rect) => {
                value(session.set_shape_rect(&ctx, slide, shape, *rect)?)
            }
            Self::SetShapeFill(slide, shape, color) => {
                value(session.set_shape_fill(&ctx, slide, shape, color.as_deref())?)
            }
            Self::SetShapeStroke(slide, shape, stroke) => {
                value(session.set_shape_stroke(&ctx, slide, shape, stroke)?)
            }
            Self::SetShapeAdjust(slide, shape, adj) => {
                value(session.set_shape_adjust(&ctx, slide, shape, adj)?)
            }
            Self::BringShapeToFront(slide, shape) => {
                value(session.bring_to_front(&ctx, slide, shape)?)
            }
            Self::SendShapeToBack(slide, shape) => value(session.send_to_back(&ctx, slide, shape)?),
            Self::BringShapeForward(slide, shape) => {
                value(session.bring_forward(&ctx, slide, shape)?)
            }
            Self::SendShapeBackward(slide, shape) => {
                value(session.send_backward(&ctx, slide, shape)?)
            }
            Self::AddComment(slide, d) => value(session.add_comment(
                &ctx,
                slide,
                &d.author,
                &d.initials,
                &d.text,
                &d.created,
                d.x_emu,
                d.y_emu,
            )?),
            Self::ReplyToComment(id, d) => value(session.reply_to_comment(
                &ctx,
                id,
                &d.author,
                &d.initials,
                &d.text,
                &d.created,
            )?),
            Self::SetCommentStatus(id, status) => {
                value(session.set_comment_status(&ctx, id, *status)?)
            }
            Self::SetCommentPosition(id, p) => {
                value(session.set_comment_position(&ctx, id, p.x_emu, p.y_emu)?)
            }
            Self::RemoveComment(id) => value(session.remove_comment(&ctx, id)?),
            Self::SetCommentFlavor(flavor) => value(session.set_comment_flavor(&ctx, *flavor)?),
            Self::Propose(request) => {
                let proposal = session.propose(request.clone())?;
                Ok(
                    json!({ "proposalId": proposal.id, "changedTargets": proposal.changes.iter().map(|change| change.key()).collect::<BTreeSet<_>>() }),
                )
            }
            Self::AcceptProposal(id, force) => value(session.accept_proposal_compact(id, *force)?),
            Self::RejectProposal(id) => {
                Ok(json!({ "proposalId": id, "rejected": session.reject_proposal(id) }))
            }
            Self::ApplyEdits(request) => Ok(serde_json::from_str(&crate::pptx_edit::outcome_json(
                &session.apply_edits(request)?,
            )?)?),
            Self::AddUndoBoundary => {
                session.add_undo_barrier();
                Ok(Value::Null)
            }
            Self::Undo => Ok(json!({ "applied": session.undo() })),
            Self::Redo => Ok(json!({ "applied": session.redo() })),
        }
    }

    fn targets(&self, result: &Value, applied: bool) -> BTreeSet<String> {
        let mut targets = BTreeSet::new();
        if !applied {
            return targets;
        }
        for key in ["slideId", "shapeId", "storyId", "commentId"] {
            if let Some(id) = result.get(key).and_then(Value::as_str) {
                targets.insert(id.to_owned());
            }
        }
        for key in ["changedTargets", "changedSlides", "changedStories"] {
            if let Some(ids) = result.get(key).and_then(Value::as_array) {
                targets.extend(ids.iter().filter_map(Value::as_str).map(str::to_owned));
            }
        }
        match self {
            Self::SetSlideNotes(id, _)
            | Self::SetSlideLayout(id, _, _)
            | Self::SetStoryParagraphs(id, _) => {
                targets.insert(id.clone());
            }
            Self::Undo | Self::Redo | Self::SetCommentFlavor(_) => {
                targets.insert("deck".into());
            }
            _ => {}
        }
        targets
    }
}

impl DeckSession {
    fn replay_diagnostics(&self) -> (u64, u64, (u64, usize), (usize, usize)) {
        (
            self.epoch(),
            self.id_counter.load(Ordering::Relaxed),
            self.proposals.borrow().counters(),
            self.undo.borrow().diagnostics(),
        )
    }

    #[doc(hidden)]
    pub fn replay_json(&self, input: &str) -> Result<String, PeerError> {
        if input.len() > crate::pptx_edit::MAX_REQUEST_BYTES {
            return Err(PeerError::new("arguments", "envelope exceeds engine limit"));
        }
        let mut envelope: Envelope = serde_json::from_str(input)?;
        if let Some(expected) = envelope.expected_outcome.as_mut() {
            canonical_numbers(expected);
            fields(
                expected,
                &["result", "applied", "changedTargets", "canUndo", "canRedo"],
            )?;
            if expected.get("result").is_none()
                || ["applied", "canUndo", "canRedo"]
                    .iter()
                    .any(|key| !expected.get(*key).is_some_and(Value::is_boolean))
                || !expected
                    .get("changedTargets")
                    .and_then(Value::as_array)
                    .is_some_and(|targets| targets.iter().all(Value::is_string))
            {
                return Err(PeerError::new("arguments", "malformed expected outcome"));
            }
        }
        let op = envelope.op.parse()?;
        self.undo.borrow().assert_replay_capture()?;
        {
            let state = self.replay_state.borrow();
            if !state.ready || state.failed || state.applying || state.opening.is_some() {
                return Err(PeerError::new("stage", "replay lane is not ready"));
            }
            if envelope.sequence > MAX_SAFE_INTEGER
                || state.sequence.checked_add(1) != Some(envelope.sequence)
            {
                return Err(PeerError::new(
                    "sequence",
                    "replay sequence is not the next safe integer",
                ));
            }
            if envelope.base_version != self.version().as_str() {
                return Err(PeerError::new("version", "replay base version differs"));
            }
        }
        let before = self.replay_diagnostics();
        self.replay_state.borrow_mut().applying = true;
        let dispatched = op.dispatch(self);
        self.replay_state.borrow_mut().applying = false;
        let result = match dispatched {
            Ok(result) => result,
            Err(error) => {
                if self.replay_diagnostics() != before {
                    self.replay_state.borrow_mut().failed = true;
                }
                return Err(error);
            }
        };
        let refused = result.get("ok") == Some(&Value::Bool(false));
        let applied = self.epoch() != before.0;
        let mut outcome = json!({
            "result": result,
            "applied": applied,
            "changedTargets": op.targets(&result, applied),
            "canUndo": self.can_undo(),
            "canRedo": self.can_redo(),
        });
        canonical_numbers(&mut outcome);
        let mut state = self.replay_state.borrow_mut();
        if !refused {
            state.sequence = envelope.sequence;
            state.revision += 1;
        }
        if envelope
            .expected_outcome
            .as_ref()
            .is_some_and(|expected| expected != &outcome)
        {
            state.failed = true;
            return Err(PeerError::new(
                "outcomeMismatch",
                "canonical replay outcome differs; retain peer for recovery",
            ));
        }
        Ok(serde_json::to_string(&Reply {
            sequence: state.sequence,
            revision: state.revision,
            version: self.version().to_string(),
            engine_version: self.version().to_string(),
            consumed: !refused,
            outcome,
        })?)
    }
}

