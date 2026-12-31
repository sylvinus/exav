use crate::hayro::interpret::FillRule;
use crate::hayro::interpret::budget::PageMemory;
use crate::hayro::interpret::color::ink::InkMode;
use crate::hayro::interpret::color::{ColorSpace, intent_of};
use crate::hayro::interpret::context::Context;
use crate::hayro::interpret::convert::{convert_dash_array, convert_line_cap, convert_line_join};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::function::stop::StopScope;
use crate::hayro::interpret::interpret::path::{
    close_path, end_path, fill_path, fill_path_impl, fill_stroke_path, stroke_path,
};
use crate::hayro::interpret::interpret::state::handle_gs;
use crate::hayro::interpret::interpret::text::TextRenderingMode;
use crate::hayro::interpret::pattern::{Pattern, ShadingPattern};
use crate::hayro::interpret::shading::Shading;
use crate::hayro::interpret::util::RectExt;
use crate::hayro::interpret::x_object::{FormXObject, ImageXObject, XObject};
use crate::hayro::smallvec::smallvec;
use crate::hayro::syntax::content::ops::TypedInstruction;
use crate::hayro::syntax::content::{Place, TypedIter};
use crate::hayro::syntax::object::dict::keys::{ANNOTS, AP, AS, F, N, OC, RECT, SUBTYPE};
use crate::hayro::syntax::object::{Array, Dict, Name, Object, Rect, Stream, dict_or_stream};
use crate::hayro::syntax::page::{Page, PageContent, Resources};
use bitflags::bitflags;
use kurbo::{Affine, Point, Shape};
use rustc_hash::FxHashMap;
use std::borrow::Cow;
use std::sync::Arc;

pub(crate) mod path;
pub(crate) mod stack;
pub(crate) mod state;
pub(crate) mod text;

const ANNOTATION_HIDDEN: u32 = 1 << 1;
const ANNOTATION_NO_VIEW: u32 = 1 << 5;

pub use state::ActiveTransferFunction;
pub(crate) use state::TextStateFont;

pub use crate::hayro::font::{CMapResolverFn, FontResolverFn};
/// A callback function for resolving warnings during interpretation.
pub type WarningSinkFn = Arc<dyn Fn(InterpreterWarning) + Send + Sync>;

#[derive(Clone)]
/// Settings that should be applied during the interpretation process.
pub struct InterpreterSettings {
    /// Resolves fonts that aren't embedded in the PDF, including the standard 14 fonts.
    pub font_resolver: FontResolverFn,
    /// Resolves cmaps that aren't embedded in the PDF.
    pub cmap_resolver: CMapResolverFn,
    /// Receives the warnings emitted during interpretation.
    pub warning_sink: WarningSinkFn,
    /// Whether [`InterpreterWarning::UnsupportedFont`] is also sent for text
    /// that has glyphs nobody can draw. A device that draws wants it; a reader
    /// of text, which goes by the Unicode, does not.
    pub missing_glyphs: bool,
    /// Whether content is read on once more than ten path operators in a row
    /// had no operands: garbage, that a person is better without and that a
    /// reader of all there is wants.
    pub damaged_paths: bool,
    /// Which parts of a page should be rendered.
    pub render_content: RenderContent,
    /// Asked before each instruction: `true` ends the interpretation there.
    pub stop: Option<StopFn>,
    /// The most one stream may decode to, set on the document when a context is
    /// made. `None` leaves what the document has.
    pub max_decoded: Option<u64>,
    /// The layers on by default are those of a print, not of a screen.
    pub print: bool,
    /// What the page may make the interpreter and the device hold. One a page:
    /// [`PageMemory::is_refused`] says whether it was read whole.
    pub memory: Arc<PageMemory>,
    /// What colours are converted to: RGB, or the inks of one pass.
    pub inks: InkMode,
}

/// Tells the interpreter to stop.
pub type StopFn = Arc<dyn Fn() -> bool + Send + Sync>;

impl Default for InterpreterSettings {
    fn default() -> Self {
        Self {
            font_resolver: Arc::new(|query| match query {
                crate::hayro::interpret::font::FontQuery::Standard(s) => Some(s.get_font_data()),
                crate::hayro::interpret::font::FontQuery::Fallback(f) => {
                    Some(f.pick_standard_font().get_font_data())
                }
            }),
            cmap_resolver: Arc::new(|_| None),
            warning_sink: Arc::new(|_| {}),
            missing_glyphs: true,
            damaged_paths: false,
            render_content: RenderContent::all(),
            stop: None,
            max_decoded: None,
            print: false,
            memory: PageMemory::new(None),
            inks: InkMode::Off,
        }
    }
}

bitflags! {
    /// The parts of a page that should be rendered.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RenderContent: u8 {
        /// The content stream of the page.
        const PAGE = 1 << 0;
        /// The annotations of the page.
        const ANNOTATIONS = 1 << 1;
    }
}

#[derive(Copy, Clone, Debug)]
/// Warnings that can occur while interpreting a PDF file.
#[non_exhaustive]
pub enum InterpreterWarning {
    /// A font the content names was not found or could not be loaded. Helvetica
    /// stands in, one byte a character, and a string with a byte that is not
    /// ASCII is left out: the page's text is not to be trusted.
    UnsupportedFont,
    /// An image failed to decode.
    ImageDecodeFailure,
    /// The normal appearance of an annotation could not be loaded.
    UnresolvedAnnotationAppearance,
    /// Content is not handed to the device: a form or pattern that does not
    /// load, or forms nested too deep.
    Skipped,
    /// Something the content asks for is missing or does not load, and no
    /// shape is left out for it: a colour space drawn as grey, a soft mask not
    /// applied, a shading, an object no resource names, or a picture object.
    Defaulted,
    /// The rest of a content stream was not read.
    ContentCut,
}

/// Interpret the page and render it into the device.
pub fn interpret_page<'a>(page: &Page<'a>, context: &mut Context<'a>, device: &mut dyn Device<'a>) {
    let resources = &page.resources();
    let render_content = context.settings.render_content;

    if render_content.contains(RenderContent::PAGE) {
        let mut content = Interpretation::new(page.content(), context);
        interpret_some(&mut content, resources, context, device, &mut || false);
    }

    if render_content.contains(RenderContent::ANNOTATIONS)
        && let Some(annot_arr) = page.raw().get::<Array<'_>>(ANNOTS)
    {
        for annot in annot_arr.filter_iter::<Dict<'_>>() {
            if context.xref.counters().is_spent() {
                (context.settings.warning_sink)(InterpreterWarning::ContentCut);
                break;
            }
            let flags = annot.get::<u32>(F).unwrap_or(0);
            if flags & (ANNOTATION_HIDDEN | ANNOTATION_NO_VIEW) == 0
                && !interpret_annotation(&annot, resources, context, device)
                && annot.get::<Dict<'_>>(AP).is_some()
            {
                (context.settings.warning_sink)(InterpreterWarning::UnresolvedAnnotationAppearance);
            }
        }
    }
}

fn is_color_operator(op: &TypedInstruction<'_, '_>) -> bool {
    matches!(
        op,
        TypedInstruction::StrokeColorDeviceGray(_)
            | TypedInstruction::NonStrokeColorDeviceGray(_)
            | TypedInstruction::StrokeColorDeviceRgb(_)
            | TypedInstruction::NonStrokeColorDeviceRgb(_)
            | TypedInstruction::StrokeColorCmyk(_)
            | TypedInstruction::NonStrokeColorCmyk(_)
            | TypedInstruction::ColorSpaceStroke(_)
            | TypedInstruction::ColorSpaceNonStroke(_)
            | TypedInstruction::StrokeColor(_)
            | TypedInstruction::NonStrokeColor(_)
            | TypedInstruction::StrokeColorNamed(_)
            | TypedInstruction::NonStrokeColorNamed(_)
    )
}

/// Draws the normal appearance of an annotation, in its layer. Its flags are
/// the caller's to check. `false`: it has none that can be drawn.
pub fn interpret_annotation<'a>(
    annot: &Dict<'a>,
    resources: &Resources<'a>,
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
) -> bool {
    // Without a box, the appearance cannot be fitted to the annotation.
    if let Some((apx, bbox)) = appearance_stream(annot)
        .and_then(|stream| FormXObject::new(&stream, &context.settings))
        .and_then(|apx| apx.bbox.map(|bbox| (apx, bbox)))
    {
        let Some(rect) = annot.get::<Rect>(RECT) else {
            return true;
        };

        let annot_rect = rect.to_kurbo();
        let transformed_rect = (apx.matrix * bbox.to_path(0.1)).bounding_box();

        let sx = annot_rect.width() / transformed_rect.width();
        let sy = annot_rect.height() / transformed_rect.height();
        let affine = Affine::new([
            sx,
            0.0,
            0.0,
            sy,
            annot_rect.x0 - sx * transformed_rect.x0,
            annot_rect.y0 - sy * transformed_rect.y0,
        ]);

        // An annotation of a hidden layer is read like other hidden content.
        let in_layer = annot.get::<Dict<'_>>(OC).map(|oc| match annot.get_ref(OC) {
            Some(oc_ref) => context.ocg_state.begin_ocg(&oc, oc_ref.into()),
            None => context.ocg_state.begin_ocmd(&oc),
        });

        context.save_state();
        context.pre_concat_affine(affine);
        context.push_root_transform();

        apx.draw(resources, context, device);
        context.pop_root_transform();
        context.restore_state(device);

        if in_layer.is_some() {
            context.ocg_state.end_marked_content();
        }
        true
    } else {
        false
    }
}

fn appearance_stream<'a>(annot: &Dict<'a>) -> Option<Stream<'a>> {
    match annot.get::<Dict<'_>>(AP)?.get::<Object<'_>>(N)? {
        Object::Stream(stream) => Some(stream),
        Object::Dict(states) => annot
            .get::<Name<'_>>(AS)
            .and_then(|state| states.get::<Stream<'_>>(state))
            .or_else(|| states.get::<Stream<'_>>(b"Off")),
        _ => None,
    }
}

/// Interpret the instructions from `ops` and render them into the device.
pub fn interpret<'a>(
    mut ops: TypedIter<'_>,
    resources: &Resources<'a>,
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
) {
    let num_states = context.num_states();
    context.save_state();
    run(
        &mut ops,
        num_states,
        resources,
        context,
        device,
        &mut || false,
    );
}

/// The content of a page part way through being interpreted.
pub struct Interpretation<'a> {
    content: Cow<'a, [u8]>,
    /// Where in `content` the next instruction is.
    place: Place,
    /// The graphics states saved before the stream.
    num_states: usize,
    done: bool,
}

impl<'a> Interpretation<'a> {
    /// Saves the graphics state: `context` is to be handed to
    /// [`interpret_some`] with nothing else done to it in between.
    pub fn new(content: PageContent<'a>, context: &mut Context<'a>) -> Self {
        let num_states = context.num_states();
        context.save_state();
        if content.is_cut {
            (context.settings.warning_sink)(InterpreterWarning::ContentCut);
        }
        let admitted = context.admits(&content.data);
        Self {
            content: if admitted {
                content.data
            } else {
                Cow::default()
            },
            place: Place::default(),
            num_states,
            done: false,
        }
    }
}

/// Interprets instructions until the stream ends or `context` is told to stop,
/// which returns `true`. `pause` is asked after each instruction: `true` returns
/// `false` with the stream where it is. A form the stream draws is one
/// instruction.
pub fn interpret_some<'a>(
    content: &mut Interpretation<'a>,
    resources: &Resources<'a>,
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    pause: &mut dyn FnMut() -> bool,
) -> bool {
    if !content.done {
        let mut ops = TypedIter::resume(&content.content, std::mem::take(&mut content.place));
        content.done = run(
            &mut ops,
            content.num_states,
            resources,
            context,
            device,
            pause,
        );
        content.place = ops.place();
    }
    content.done
}

/// [`interpret_some`] for a stream whose graphics state is saved, with
/// `num_states` before it.
fn run<'a, 'o>(
    ops: &mut TypedIter<'o>,
    num_states: usize,
    resources: &Resources<'a>,
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    pause: &mut dyn FnMut() -> bool,
) -> bool {
    let _scope = StopScope::new(context.settings.stop.clone());
    let mut font_dict_cache = FxHashMap::<Name<'o>, Dict<'a>>::default();
    let mut ran = false;

    loop {
        if ran && pause() {
            return false;
        }
        ran = true;
        if !context.settings.damaged_paths && ops.paths_are_damaged() {
            (context.settings.warning_sink)(InterpreterWarning::Skipped);
            break;
        }
        let Some(op) = ops.next() else {
            if ops.is_cut() {
                (context.settings.warning_sink)(InterpreterWarning::ContentCut);
            }
            break;
        };
        if context.settings.memory.is_refused()
            || context.settings.stop.as_ref().is_some_and(|stop| stop())
        {
            break;
        }
        if context.xref.counters().is_spent() {
            (context.settings.warning_sink)(InterpreterWarning::ContentCut);
            break;
        }
        if context.is_uncolored && is_color_operator(&op) {
            continue;
        }
        match op {
            TypedInstruction::SaveState(_) => context.save_state(),
            TypedInstruction::StrokeColorDeviceRgb(s) => {
                context.stroke_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_rgb());
                context.stroke_paint_mut().color =
                    smallvec![s.0.as_f32(), s.1.as_f32(), s.2.as_f32()];
                context.stroke_paint_mut().pattern = None;
            }
            TypedInstruction::StrokeColorDeviceGray(s) => {
                context.stroke_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_gray());
                context.stroke_paint_mut().color = smallvec![s.0.as_f32()];
                context.stroke_paint_mut().pattern = None;
            }
            TypedInstruction::StrokeColorCmyk(s) => {
                context.stroke_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_cmyk());
                context.stroke_paint_mut().color =
                    smallvec![s.0.as_f32(), s.1.as_f32(), s.2.as_f32(), s.3.as_f32()];
                context.stroke_paint_mut().pattern = None;
            }
            TypedInstruction::LineWidth(w) => {
                context.stroke_props_mut().line_width = w.0.as_f32();
            }
            TypedInstruction::LineCap(c) => {
                context.stroke_props_mut().line_cap = convert_line_cap(c);
            }
            TypedInstruction::LineJoin(j) => {
                context.stroke_props_mut().line_join = convert_line_join(j);
            }
            TypedInstruction::MiterLimit(l) => {
                context.stroke_props_mut().miter_limit = l.0.as_f32();
            }
            TypedInstruction::Transform(t) => {
                context.pre_concat_transform(t);
            }
            TypedInstruction::RectPath(r) => {
                let rect = kurbo::Rect::new(
                    r.0.as_f64(),
                    r.1.as_f64(),
                    r.0.as_f64() + r.2.as_f64(),
                    r.1.as_f64() + r.3.as_f64(),
                );
                if context.grow_path(5) {
                    context.path_mut().extend(rect.path_elements(0.1));
                }

                let p = Point::new(r.0.as_f64(), r.1.as_f64());
                *(context.last_point_mut()) = p;
                *(context.sub_path_start_mut()) = p;
            }
            TypedInstruction::MoveTo(m) => {
                let p = Point::new(m.0.as_f64(), m.1.as_f64());
                *(context.last_point_mut()) = p;
                *(context.sub_path_start_mut()) = p;
                if context.grow_path(1) {
                    context.path_mut().move_to(p);
                }
            }
            TypedInstruction::FillPathEvenOdd(_) => {
                fill_path(context, device, FillRule::EvenOdd);
            }
            TypedInstruction::FillPathNonZero(_) => {
                fill_path(context, device, FillRule::NonZero);
            }
            TypedInstruction::FillPathNonZeroCompatibility(_) => {
                fill_path(context, device, FillRule::NonZero);
            }
            TypedInstruction::FillAndStrokeEvenOdd(_) => {
                fill_stroke_path(context, device, FillRule::EvenOdd);
            }
            TypedInstruction::FillAndStrokeNonZero(_) => {
                fill_stroke_path(context, device, FillRule::NonZero);
            }
            TypedInstruction::CloseAndStrokePath(_) => {
                close_path(context);
                stroke_path(context, device);
            }
            TypedInstruction::CloseFillAndStrokeEvenOdd(_) => {
                close_path(context);
                fill_stroke_path(context, device, FillRule::EvenOdd);
            }
            TypedInstruction::CloseFillAndStrokeNonZero(_) => {
                close_path(context);
                fill_stroke_path(context, device, FillRule::NonZero);
            }
            TypedInstruction::NonStrokeColorDeviceGray(s) => {
                context.fill_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_gray());
                context.fill_paint_mut().color = smallvec![s.0.as_f32()];
                context.fill_paint_mut().pattern = None;
            }
            TypedInstruction::NonStrokeColorDeviceRgb(s) => {
                context.fill_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_rgb());
                context.fill_paint_mut().color =
                    smallvec![s.0.as_f32(), s.1.as_f32(), s.2.as_f32()];
                context.fill_paint_mut().pattern = None;
            }
            TypedInstruction::NonStrokeColorCmyk(s) => {
                context.fill_paint_mut().color_space =
                    context.device_space(resources, ColorSpace::device_cmyk());
                context.fill_paint_mut().color =
                    smallvec![s.0.as_f32(), s.1.as_f32(), s.2.as_f32(), s.3.as_f32()];
                context.fill_paint_mut().pattern = None;
            }
            TypedInstruction::LineTo(m) => {
                if !context.path().elements().is_empty() && context.grow_path(1) {
                    let p = Point::new(m.0.as_f64(), m.1.as_f64());
                    *(context.last_point_mut()) = p;
                    context.path_mut().line_to(p);
                }
            }
            TypedInstruction::CubicTo(c) => {
                if !context.path().elements().is_empty() && context.grow_path(1) {
                    let p1 = Point::new(c.0.as_f64(), c.1.as_f64());
                    let p2 = Point::new(c.2.as_f64(), c.3.as_f64());
                    let p3 = Point::new(c.4.as_f64(), c.5.as_f64());

                    *(context.last_point_mut()) = p3;

                    context.path_mut().curve_to(p1, p2, p3);
                }
            }
            TypedInstruction::CubicStartTo(c) => {
                if !context.path().elements().is_empty() && context.grow_path(1) {
                    let p1 = *context.last_point();
                    let p2 = Point::new(c.0.as_f64(), c.1.as_f64());
                    let p3 = Point::new(c.2.as_f64(), c.3.as_f64());

                    *(context.last_point_mut()) = p3;

                    context.path_mut().curve_to(p1, p2, p3);
                }
            }
            TypedInstruction::CubicEndTo(c) => {
                if !context.path().elements().is_empty() && context.grow_path(1) {
                    let p2 = Point::new(c.0.as_f64(), c.1.as_f64());
                    let p3 = Point::new(c.2.as_f64(), c.3.as_f64());

                    *(context.last_point_mut()) = p3;

                    context.path_mut().curve_to(p2, p3, p3);
                }
            }
            TypedInstruction::ClosePath(_) => {
                close_path(context);
            }
            TypedInstruction::SetGraphicsState(gs) => {
                if let Some(gs) = resources.get_ext_g_state(gs.0) {
                    handle_gs(&gs, context, resources);
                }
            }
            TypedInstruction::StrokePath(_) => {
                stroke_path(context, device);
            }
            TypedInstruction::EndPath(_) => end_path(context, device),
            TypedInstruction::NonStrokeColor(c) => {
                let paint = context.fill_paint_mut();
                paint.color = c.0.into_iter().map(|n| n.as_f32()).collect();
                paint.pattern = None;
            }
            TypedInstruction::StrokeColor(c) => {
                let paint = context.stroke_paint_mut();
                paint.color = c.0.into_iter().map(|n| n.as_f32()).collect();
                paint.pattern = None;
            }
            TypedInstruction::ClipNonZero(_) => {
                *(context.clip_mut()) = Some(FillRule::NonZero);
            }
            TypedInstruction::ClipEvenOdd(_) => {
                *(context.clip_mut()) = Some(FillRule::EvenOdd);
            }
            TypedInstruction::RestoreState(_) => {
                // An unmatched `Q` must not restore the state saved on entry to this stream.
                if context.num_states() > num_states + 1 {
                    context.restore_state(device);
                }
            }
            TypedInstruction::FlatnessTolerance(_) => {}
            TypedInstruction::ColorSpaceStroke(c) => {
                let cs = if let Some(named) = ColorSpace::new_from_name(c.0) {
                    context.device_space(resources, named)
                } else {
                    context.get_color_space(resources, c.0).unwrap_or_else(|| {
                        context.defaulted();
                        ColorSpace::device_gray()
                    })
                };

                if !cs.is_pattern() {
                    context.stroke_paint_mut().pattern = None;
                }
                context.stroke_paint_mut().color = cs.initial_color();
                context.stroke_paint_mut().color_space = cs;
            }
            TypedInstruction::ColorSpaceNonStroke(c) => {
                let cs = if let Some(named) = ColorSpace::new_from_name(c.0) {
                    context.device_space(resources, named)
                } else {
                    context.get_color_space(resources, c.0).unwrap_or_else(|| {
                        context.defaulted();
                        ColorSpace::device_gray()
                    })
                };

                if !cs.is_pattern() {
                    context.fill_paint_mut().pattern = None;
                }
                context.fill_paint_mut().color = cs.initial_color();
                context.fill_paint_mut().color_space = cs;
            }
            TypedInstruction::DashPattern(p) => {
                context.stroke_props_mut().dash_offset = p.1.as_f32();
                if let Some(dashes) = convert_dash_array(p.0, &context.settings.memory) {
                    context.stroke_props_mut().dash_array = dashes;
                }
            }
            TypedInstruction::RenderingIntent(r) => {
                context.compositing_mut().intent = Some(intent_of(r.0));
            }
            TypedInstruction::NonStrokeColorNamed(n) => {
                context.fill_paint_mut().color = n.0.into_iter().map(|n| n.as_f32()).collect();
                context.fill_paint_mut().pattern = n.1.and_then(|name| {
                    let pattern = resources
                        .get_pattern(name)
                        .and_then(|d| Pattern::new(d, context, context.fill_paint()));
                    if pattern.is_none() {
                        // Paints nothing, not the colour of the space before. A
                        // Pattern space is kept with the space under it.
                        let paint = context.fill_paint_mut();
                        if !paint.color_space.is_pattern() {
                            paint.color_space = ColorSpace::pattern();
                        }
                        context.skipped();
                    }
                    pattern
                });
            }
            TypedInstruction::StrokeColorNamed(n) => {
                context.stroke_paint_mut().color = n.0.into_iter().map(|n| n.as_f32()).collect();
                context.stroke_paint_mut().pattern = n.1.and_then(|name| {
                    let pattern = resources
                        .get_pattern(name)
                        .and_then(|d| Pattern::new(d, context, context.stroke_paint()));
                    if pattern.is_none() {
                        let paint = context.stroke_paint_mut();
                        if !paint.color_space.is_pattern() {
                            paint.color_space = ColorSpace::pattern();
                        }
                        context.skipped();
                    }
                    pattern
                });
            }
            TypedInstruction::BeginMarkedContentWithProperties(bdc) => {
                let properties = bdc
                    .1
                    .clone()
                    .into_name()
                    .and_then(|name| resources.properties.get::<Dict<'_>>(name))
                    .or_else(|| dict_or_stream(bdc.1).map(|(props, _)| props.clone()));

                let oc = bdc
                    .1
                    .clone()
                    .into_name()
                    .and_then(|name| {
                        let r = resources.properties.get_ref(name.as_ref())?;
                        let d = resources
                            .properties
                            .get::<Dict<'_>>(name)
                            .unwrap_or_default();
                        Some((d, r))
                    })
                    .or_else(|| {
                        let (props, _) = dict_or_stream(bdc.1)?;
                        let r = props.get_ref(OC)?;
                        let d = props.get::<Dict<'_>>(OC).unwrap_or_default();
                        Some((d, r))
                    });

                if let Some((dict, oc_ref)) = oc {
                    context.ocg_state.begin_ocg(&dict, oc_ref.into());
                } else {
                    context.ocg_state.begin_marked_content();
                }

                device.begin_marked_content(bdc.0, properties.as_ref());
            }
            TypedInstruction::MarkedContentPointWithProperties(_) => {}
            TypedInstruction::EndMarkedContent(_) => {
                context.ocg_state.end_marked_content();
                device.end_marked_content();
            }
            TypedInstruction::MarkedContentPoint(_) => {}
            TypedInstruction::BeginMarkedContent(bmc) => {
                context.ocg_state.begin_marked_content();
                device.begin_marked_content(bmc.0, None);
            }
            TypedInstruction::BeginText(_) => {
                context.text_state_mut().text_matrix = Affine::IDENTITY;
                context.text_state_mut().text_line_matrix = Affine::IDENTITY;
            }
            TypedInstruction::SetTextMatrix(m) => {
                let m = Affine::new([
                    m.0.as_f64(),
                    m.1.as_f64(),
                    m.2.as_f64(),
                    m.3.as_f64(),
                    m.4.as_f64(),
                    m.5.as_f64(),
                ]);
                context.text_state_mut().text_line_matrix = m;
                context.text_state_mut().text_matrix = m;
            }
            TypedInstruction::EndText(_) => {
                let outlines = std::mem::take(&mut context.text_clip);

                if outlines.segments().next().is_some() {
                    // Transformed where it is: a copy would be twice the room.
                    let mut clip_path = outlines;
                    clip_path.apply_affine(context.ctm());

                    context.push_clip_path(clip_path, FillRule::NonZero, device);
                }
                context.text_clip_held.release();
            }
            TypedInstruction::TextFont(t) => {
                let name = t.0;

                let font = if let Some(font_dict) = font_dict_cache.get(name).cloned() {
                    context.resolve_font(&font_dict)
                } else if let Some(font_dict) = resources.get_font(name) {
                    font_dict_cache.insert(name.clone(), font_dict.clone());
                    context.resolve_font(&font_dict)
                } else {
                    (context.settings.warning_sink)(InterpreterWarning::UnsupportedFont);
                    context.fallback_font()
                };

                context.text_state_mut().font_size = t.1.as_f32();
                context.text_state_mut().font = font;
            }
            TypedInstruction::ShowText(s) => {
                text::show_text_string(context, device, resources, s.0);
            }
            TypedInstruction::ShowTexts(s) => {
                text::begin_glyph_run(context);
                for obj in s.0.iter::<Object<'_>>() {
                    match obj {
                        Object::Number(num) => {
                            text::apply_glyph_run_adjustment(context, num.as_f32());
                        }
                        Object::String(text) => {
                            text::append_text_string(context, resources, &text);
                        }
                        _ => {}
                    }
                }
                text::show_glyph_run(context, device);
            }
            TypedInstruction::HorizontalScaling(h) => {
                context.text_state_mut().horizontal_scaling = h.0.as_f32();
            }
            TypedInstruction::TextLeading(tl) => {
                context.text_state_mut().leading = tl.0.as_f32();
            }
            TypedInstruction::CharacterSpacing(c) => {
                context.text_state_mut().char_space = c.0.as_f32();
            }
            TypedInstruction::WordSpacing(w) => {
                context.text_state_mut().word_space = w.0.as_f32();
            }
            TypedInstruction::NextLine(n) => {
                let (tx, ty) = (n.0.as_f64(), n.1.as_f64());
                text::next_line(context, tx, ty);
            }
            TypedInstruction::NextLineUsingLeading(_) => {
                text::next_line(context, 0.0, -context.text_state().leading as f64);
            }
            TypedInstruction::NextLineAndShowText(n) => {
                text::next_line(context, 0.0, -context.text_state().leading as f64);
                text::show_text_string(context, device, resources, n.0);
            }
            TypedInstruction::TextRenderingMode(r) => {
                let mode = match r.0.as_i64() {
                    0 => TextRenderingMode::Fill,
                    1 => TextRenderingMode::Stroke,
                    2 => TextRenderingMode::FillStroke,
                    3 => TextRenderingMode::Invisible,
                    4 => TextRenderingMode::FillAndClip,
                    5 => TextRenderingMode::StrokeAndClip,
                    6 => TextRenderingMode::FillAndStrokeAndClip,
                    7 => TextRenderingMode::Clip,
                    _ => TextRenderingMode::Fill,
                };

                context.text_state_mut().render_mode = mode;
            }
            TypedInstruction::NextLineAndSetLeading(n) => {
                let (tx, ty) = (n.0.as_f64(), n.1.as_f64());
                context.text_state_mut().leading = -ty as f32;
                text::next_line(context, tx, ty);
            }
            TypedInstruction::ShapeGlyph(_) => {}
            TypedInstruction::XObject(x) => {
                let cache = context.interpreter_cache.object_cache.clone();
                let settings = context.settings.clone();
                let transfer_function = context.compositing().transfer_function.clone();
                let stream = resources.get_x_object(x.0);
                let x_object = stream.as_ref().and_then(|s| {
                    XObject::new(
                        s,
                        |name| context.get_color_space(resources, name),
                        &settings,
                        &cache,
                        transfer_function.clone(),
                    )
                });
                match (stream, x_object) {
                    (Some(stream), Some(x_object)) if context.enter_stream(stream.obj_id()) => {
                        x_object.draw(resources, context, device);
                        context.leave_stream();
                    }
                    // A form that does not load or draws itself.
                    (Some(stream), x_object)
                        if x_object.is_some()
                            || stream
                                .dict()
                                .get::<Name<'_>>(SUBTYPE)
                                .is_some_and(|kind| kind.as_ref() == b"Form") =>
                    {
                        context.skipped();
                    }
                    // Nothing is named, or a picture, which is read on its
                    // own as an object of the file.
                    _ => context.defaulted(),
                }
            }
            TypedInstruction::InlineImage(i) => {
                let warning_sink = context.settings.warning_sink.clone();
                let transfer_function = context.compositing().transfer_function.clone();
                let cache = context.interpreter_cache.object_cache.clone();
                if let Some(x_object) = ImageXObject::new(
                    i.0,
                    |name| context.get_color_space(resources, name),
                    &warning_sink,
                    &cache,
                    transfer_function,
                ) {
                    x_object.draw(context, device);
                } else {
                    context.skipped();
                }
            }
            TypedInstruction::TextRise(t) => {
                context.text_state_mut().rise = t.0.as_f32();
            }
            TypedInstruction::Shading(_) if context.is_uncolored => {}
            TypedInstruction::Shading(s) => {
                context.announce_layers(device);

                let transfer_function = context.compositing().transfer_function.clone();

                if let Some(mut shading) = resources.get_shading(s.0).and_then(|o| {
                    let (dict, stream) = dict_or_stream(&o)?;
                    Shading::new(dict, stream, &context.interpreter_cache.object_cache)
                }) {
                    shading.background = None;

                    let mut bbox = context.bbox();
                    if let Some(bounds) = shading.mesh_bounds {
                        // Snapped outwards so the sampled texture stays aligned with device pixels.
                        let bounds = context.ctm().transform_rect_bbox(bounds);
                        bbox = bbox.intersect(bounds.expand().inflate(1.0, 1.0));
                    }

                    let mut pattern = Pattern::Shading(ShadingPattern {
                        shading: Arc::new(shading),
                        matrix: Affine::IDENTITY,
                        opacity: 1.0,
                        transfer_function: transfer_function.clone(),
                        marks: Default::default(),
                    });
                    pattern.pre_concat_transform(context.ctm());

                    context.save_state();
                    let paint = context.fill_paint_mut();
                    paint.pattern = Some(pattern);
                    paint.color_space = ColorSpace::pattern();

                    let bbox = bbox.to_path(0.1);
                    let inverted_bbox = context.ctm().inverse() * bbox;
                    fill_path_impl(context, device, FillRule::NonZero, Some(&inverted_bbox));

                    context.restore_state(device);
                } else {
                    context.defaulted();
                }
            }
            TypedInstruction::BeginCompatibility(_) => {}
            TypedInstruction::EndCompatibility(_) => {}
            TypedInstruction::ColorGlyph(_) => {}
            TypedInstruction::ShowTextWithParameters(t) => {
                context.text_state_mut().word_space = t.0.as_f32();
                context.text_state_mut().char_space = t.1.as_f32();
                text::next_line(context, 0.0, -context.text_state().leading as f64);
                text::show_text_string(context, device, resources, t.2);
            }
            _ => {}
        }
    }

    // A pending path, including `W`/`W*`, can't continue past its content stream.
    context.clear_path();
    *(context.clip_mut()) = None;

    while context.num_states() > num_states {
        context.restore_state(device);
    }
    true
}
