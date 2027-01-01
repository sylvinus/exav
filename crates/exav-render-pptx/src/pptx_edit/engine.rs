// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use exav_render_ooxml::shim::yrs::updates::decoder::Decode;
use exav_render_ooxml::shim::yrs::updates::encoder::Encode;
use exav_render_ooxml::shim::yrs::{StickyIndex, Subscription};

use crate::pptx_edit::structured::{PptxExportOptions, export_outcome_json};
use crate::pptx_edit::{
    CaretAnchor, CommentFlavor, DeckSession, DeckSnapshot, EditCtx, EditRequest, FindRequest,
    LineDraft, MAX_REQUEST_BYTES, PictureDraft, PresetShapeDraft, ReadRequest, ShapeDraft,
    ShapeReceipt, ShapeRect, ShapeStroke, SlideReceipt, TextReceipt, TextStyle, TextStylePatch,
    TransformReceipt, UpdateEvent, UpdateOrigin, outcome_json, oversized_request,
};

pub fn parse_pptx_json(data: &[u8]) -> Result<String, EngineError> {
    let package =
        crate::pptx_parse::parse_pptx(data).map_err(|error| EngineError::message(error.to_string()))?;
    serde_json::to_string(&package).map_err(|error| EngineError::message(error.to_string()))
}

pub fn parse_pptx_json_without_media(data: &[u8]) -> Result<String, EngineError> {
    let package =
        crate::pptx_parse::parse_pptx(data).map_err(|error| EngineError::message(error.to_string()))?;
    let metadata = PptxPackageWithoutMedia {
        presentation: &package.presentation,
        slides: &package.slides,
        layouts: &package.layouts,
        masters: &package.masters,
        themes: &package.themes,
        charts: &package.charts,
        diagram_drawings: &package.diagram_drawings,
        media: package
            .media
            .iter()
            .map(|part| MediaSummary {
                part_path: &part.part_path,
                content_type: &part.content_type,
                byte_length: part.bytes.len(),
            })
            .collect(),
        table_styles: &package.table_styles,
        comment_authors: &package.comment_authors,
        comments: &package.comments,
        comment_flavor: &package.comment_flavor,
        relationships: &package.relationships,
        shape_elements: package.models_connectors().then_some("withConnectors"),
    };
    serde_json::to_string(&metadata).map_err(|error| EngineError::message(error.to_string()))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PptxPackageWithoutMedia<'a> {
    presentation: &'a crate::pptx_parse::Presentation,
    slides: &'a [crate::pptx_parse::Slide],
    layouts: &'a [crate::pptx_parse::SlideLayout],
    masters: &'a [crate::pptx_parse::SlideMaster],
    themes: &'a [crate::pptx_parse::ThemePart],
    charts: &'a [crate::pptx_parse::ChartPart],
    #[serde(skip_serializing_if = "Vec::is_empty")]
    diagram_drawings: &'a Vec<crate::pptx_parse::DiagramDrawing>,
    media: Vec<MediaSummary<'a>>,
    #[serde(skip_serializing_if = "exav_render_ooxml::ooxml_drawingml::TableStyleList::is_empty")]
    table_styles: &'a exav_render_ooxml::ooxml_drawingml::TableStyleList,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    comment_authors: &'a Vec<crate::pptx_parse::CommentAuthor>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    comments: &'a Vec<crate::pptx_parse::Comment>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment_flavor: &'a Option<crate::pptx_parse::CommentFlavor>,
    relationships: &'a BTreeMap<String, Vec<crate::pptx_parse::Relationship>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shape_elements: Option<&'static str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MediaSummary<'a> {
    part_path: &'a str,
    content_type: &'a str,
    byte_length: usize,
}

pub fn version() -> &'static str {
    "0.7.1"
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EngineError {
    pub kind: ErrorKind,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// thrown as a plain string (today: JsValue::from_str)
    Message,
    /// thrown as an Error named "PresentationPeerError" with a string `code` property (today: peer_error)
    Peer { code: String },
    /// thrown as an Error named "PptxEditDecodeError" (today: validateEditsJson decode failure)
    Decode,
    /// thrown as an Error named "PptxResourceLimitError" (a font, image or text budget refused)
    ResourceLimit,
}

impl EngineError {
    pub fn message(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::Message,
            message: message.into(),
        }
    }

    pub fn peer(code: String, message: String) -> Self {
        Self {
            kind: ErrorKind::Peer { code },
            message,
        }
    }

    pub fn decode(message: String) -> Self {
        Self {
            kind: ErrorKind::Decode,
            message,
        }
    }

}

impl fmt::Display for EngineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for EngineError {}

#[derive(Clone, Copy)]
pub struct Host {
    pub entropy: fn() -> u64,
    pub timer_ms: fn() -> f64,
}

pub struct Document {
    session: DeckSession,
    update_observer: Option<UpdateObserver>,
    host: Host,
}

struct UpdateObserver {
    pending: Arc<Mutex<VecDeque<UpdateEvent>>>,
    _subscription: Subscription,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteTextArgs {
    story_id: String,
    start: u32,
    end: u32,
    #[serde(default)]
    allow_paragraph_join: bool,
}

/// boundary stage latencies of one profiled edit, in milliseconds.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EditProfile {
    parse_ms: f64,
    apply_ms: f64,
    serialize_ms: f64,
}

impl Document {
    pub fn client_id(&self) -> f64 {
        self.session.client_id() as f64
    }

    // Version-checked host edits. Requests and results are JSON; policy outcomes come back as
    // `{"ok":true,...}` or `{"ok":false,"version","failure":{"code","message","stepIndex"?,
    // "conflictingStepIndex"?,"target"?}}`, while malformed requests throw.

    pub fn media_bytes(&self, part_path: &str) -> Result<Vec<u8>, EngineError> {
        self.session.media_bytes(part_path).map_err(message_error)
    }

    pub fn can_undo(&self) -> bool {
        self.session.can_undo()
    }

    pub fn can_redo(&self) -> bool {
        self.session.can_redo()
    }
}

impl Document {
    fn oversized(&self) -> Result<String, EngineError> {
        outcome_json::<()>(&Err(oversized_request(self.session.version()))).map_err(message_error)
    }

    fn opened(session: DeckSession, host: Host) -> Self {
        session.rotate_version((host.entropy)());
        Self {
            session,
            update_observer: None,
            host,
        }
    }

    pub fn session(&self) -> &DeckSession {
        &self.session
    }

    fn delete_text(&self, args: DeleteTextArgs) -> Result<TextReceipt, EngineError> {
        if args.allow_paragraph_join {
            return self
                .session
                .delete_text_joining_paragraphs(
                    &local_context(),
                    &args.story_id,
                    args.start,
                    args.end,
                )
                .map_err(message_error);
        }
        self.session
            .delete_text(&local_context(), &args.story_id, args.start, args.end)
            .map_err(message_error)
    }

}

fn local_context() -> EditCtx {
    EditCtx::local("wasm")
}

fn json(value: impl Serialize) -> Result<String, EngineError> {
    serde_json::to_string(&value).map_err(message_error)
}

fn message_error(error: impl fmt::Display) -> EngineError {
    EngineError::message(error.to_string())
}

