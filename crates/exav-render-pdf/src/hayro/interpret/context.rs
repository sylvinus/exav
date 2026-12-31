use crate::hayro::font::Places;
use crate::hayro::interpret::budget::Held;
use crate::hayro::interpret::cache::{Cache, CacheKey};
use crate::hayro::interpret::color::{Color, ColorSpace};
use crate::hayro::interpret::convert::convert_transform;
use crate::hayro::interpret::font::{FontCache, PositionedGlyph, StandardFont};
use crate::hayro::interpret::interpret::stack::StateStack;
use crate::hayro::interpret::interpret::state::{
    ClipType, CompositingState, PaintData, PaintState, State, TextState, TextStateFont,
};
use crate::hayro::interpret::ocg::{self, Hidden, OcgState};
use crate::hayro::interpret::util::{BezPathExt, Float64Ext, hash128};
use crate::hayro::interpret::{
    ClipPath, Device, DrawProps, FillRule, InterpreterSettings, InterpreterWarning, Paint,
    StrokeProps,
};
use crate::hayro::smallvec::smallvec;
use crate::hayro::syntax::Sparse;
use crate::hayro::syntax::content::ops::Transform;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::dict::keys::{SUBTYPE, TYPE0};
use crate::hayro::syntax::object::stream::DecodeFailure;
use crate::hayro::syntax::object::{Name, Object, ObjectIdentifier, Stream};
use crate::hayro::syntax::page::Resources;
use crate::hayro::syntax::xref::XRef;
use kurbo::{Affine, BezPath, PathEl, Point, Rect, Shape};
use std::borrow::Cow;
use std::cell::OnceCell;
use std::ops::Deref;
use std::rc::Rc;

pub(crate) const MAX_NESTED_INTERPRETATION_DEPTH: u32 = 50;

/// A cache shared by interpreter invocations on the same document.
// TODO: Cache keys are only unique within a document (streams, for example, are keyed by
// their object identifier), so a cache shared across documents can mix up their objects.
#[derive(Clone)]
pub struct InterpreterCache<'a> {
    pub(crate) font_cache: FontCache<'a>,
    pub(crate) object_cache: Cache,
    places: Rc<Places>,
    /// The layers that are off when the document is viewed, and when it is
    /// printed.
    hidden: Rc<[OnceCell<Hidden>; 2]>,
}

impl<'a> Default for InterpreterCache<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> InterpreterCache<'a> {
    /// Create a new interpreter cache.
    pub fn new() -> Self {
        Self {
            font_cache: FontCache::new(),
            object_cache: Cache::new(),
            places: Rc::default(),
            hidden: Rc::default(),
        }
    }

    /// To be called before a page: where a function did not fit beside those
    /// kept, the colour spaces and shadings that hold them are dropped.
    pub fn make_room(&self, xref: &XRef<'_>) {
        if xref.counters().take_crowded() {
            self.object_cache.clear();
        }
    }

    pub(crate) fn key_of(&self, resources: &Resources<'a>) -> u128 {
        let dicts = [
            &resources.ext_g_states,
            &resources.fonts,
            &resources.properties,
            &resources.color_spaces,
            &resources.x_objects,
            &resources.patterns,
            &resources.shadings,
        ];
        hash128(&dicts.map(|dict| self.places.key(dict.data(), || dict.cache_key())))
    }

    /// Read once: each glyph of a Type 3 font and each cell of a pattern has a
    /// context.
    fn hidden_layers(&self, xref: &XRef<'_>, print: bool) -> Hidden {
        let kept = &self.hidden[usize::from(print)];
        if let Some(hidden) = kept.get() {
            return hidden.clone();
        }
        let misses = xref.sparse().map(Sparse::misses);
        let hidden = xref
            .get::<Dict<'_>>(xref.root_id())
            .map(|catalog| ocg::hidden(&catalog, print))
            .unwrap_or_default();
        // Read with a part of the file missing: not the layers as they are.
        if misses == xref.sparse().map(Sparse::misses) {
            let _ = kept.set(hidden.clone());
        }
        hidden
    }
}

/// The content of a form, a pattern or a glyph, and its room for as long as it
/// is kept. The sink is told of one that does not decode; one past the
/// decoder's bound is said by `Counters::take_cut`, and one there is no room
/// for by `PageMemory::is_refused`.
pub(crate) fn decode_content<'a>(
    stream: &Stream<'a>,
    settings: &InterpreterSettings,
) -> Option<(Cow<'a, [u8]>, Held)> {
    let decoded = stream.decoded_data();
    if decoded
        .as_ref()
        .is_err_and(|why| !matches!(why, DecodeFailure::TooLarge))
    {
        (settings.warning_sink)(InterpreterWarning::ContentCut);
    }
    let decoded = decoded.ok()?;
    let mut held = Held::new(&settings.memory);
    let owned = match &decoded {
        Cow::Owned(data) => data.len(),
        Cow::Borrowed(_) => 0,
    };
    held.take(owned).then_some((decoded, held))
}

/// A per-page interpretation context that borrows shared data from an [`InterpreterCache`].
pub struct Context<'a> {
    stack: StateStack<'a>,
    path: BezPath,
    sub_path_start: Point,
    last_point: Point,
    clip: Option<FillRule>,
    root_transforms: Vec<Affine>,
    bbox: Vec<Rect>,
    pub(crate) settings: InterpreterSettings,
    pub(crate) interpreter_cache: InterpreterCache<'a>,
    pub(crate) xref: &'a XRef<'a>,
    pub(crate) ocg_state: OcgState,
    nesting_depth: u32,
    /// The content streams being interpreted, so that one does not invoke itself.
    pub(crate) active_streams: Vec<ObjectIdentifier>,
    /// In an uncolored pattern or Type 3 glyph, colour operators are ignored.
    pub(crate) is_uncolored: bool,
    pub(crate) shape_paints: Option<(Paint<'a>, Paint<'a>)>,
    pub(crate) glyph_scratch: Vec<PositionedGlyph<'a>>,
    /// The outlines of the text shown so far to clip with, until `ET`. Not in
    /// the text state, which each `q` copies.
    pub(crate) text_clip: BezPath,
    /// The room of `path`, `text_clip`, `glyph_scratch` and of the clips open,
    /// in `settings.memory`.
    path_held: Held,
    pub(crate) text_clip_held: Held,
    pub(crate) scratch_held: Held,
    clips_held: Held,
}

/// A list with more room than this, in bytes, gives it back once emptied.
pub(crate) const LONG_LIST: u64 = 1 << 20;

/// What a clip takes while it is open, in the stacks here.
const CLIP_BYTES: usize = size_of::<Rect>() + size_of::<ClipType>();

impl<'a> Context<'a> {
    /// Create a new context.
    pub fn new(
        initial_transform: Affine,
        bbox: Rect,
        cache: &InterpreterCache<'a>,
        xref: &'a XRef<'a>,
        settings: InterpreterSettings,
    ) -> Self {
        let state = State::new(initial_transform);

        Self::new_with(initial_transform, bbox, cache, xref, settings, state, 0)
    }

    pub(crate) fn new_with(
        initial_transform: Affine,
        bbox: Rect,
        cache: &InterpreterCache<'a>,
        xref: &'a XRef<'a>,
        settings: InterpreterSettings,
        state: State<'a>,
        nesting_depth: u32,
    ) -> Self {
        if let Some(max) = settings.max_decoded {
            xref.counters().set_max_decoded(max);
        }
        let ocg_state = OcgState::new(cache.hidden_layers(xref, settings.print), &settings.memory);
        let held = || Held::new(&settings.memory);
        let (path_held, text_clip_held, scratch_held, clips_held) =
            (held(), held(), held(), held());

        Self {
            stack: StateStack::new(state),
            settings,
            path_held,
            text_clip_held,
            scratch_held,
            clips_held,
            xref,
            root_transforms: vec![initial_transform],
            last_point: Point::default(),
            sub_path_start: Point::default(),
            clip: None,
            bbox: vec![bbox],
            path: BezPath::new(),
            interpreter_cache: cache.clone(),
            ocg_state,
            nesting_depth,
            active_streams: Vec::new(),
            is_uncolored: false,
            shape_paints: None,
            glyph_scratch: Vec::new(),
            text_clip: BezPath::new(),
        }
    }

    /// Whether `content` may be interpreted: what is decoded and interpreted
    /// is bounded in all (`Counters::set_max_work`).
    #[allow(clippy::ptr_arg, reason = "borrowed and owned are not counted alike")]
    pub(crate) fn admits(&self, content: &Cow<'_, [u8]>) -> bool {
        let counters = self.xref.counters();
        // The decoding of the rest was counted when it was done.
        if matches!(content, Cow::Borrowed(_)) {
            counters.add_work(content.len() as u64);
        }
        let admits = !counters.is_spent();
        if !admits {
            (self.settings.warning_sink)(InterpreterWarning::ContentCut);
        }
        admits
    }

    /// Runs `draw` with `transform` ahead of the current one.
    pub fn under<D: Device<'a>>(
        &mut self,
        transform: Affine,
        device: &mut D,
        draw: impl FnOnce(&mut Self, &mut D),
    ) {
        self.save_state();
        self.pre_concat_affine(transform);
        draw(self, device);
        self.restore_state(device);
    }

    pub(crate) fn save_state(&mut self) {
        self.stack.save();
    }

    pub(crate) fn bbox(&self) -> Rect {
        self.bbox
            .last()
            .copied()
            .unwrap_or_else(|| Rect::new(0.0, 0.0, 1.0, 1.0))
    }

    fn push_bbox(&mut self, bbox: Rect) {
        let new = self.bbox().intersect(bbox);
        self.bbox.push(new);
    }

    /// Clips to `clip_path`, and gives its room back to the caller.
    pub(crate) fn push_clip_path(
        &mut self,
        clip_path: BezPath,
        fill: FillRule,
        device: &mut dyn Device<'a>,
    ) -> BezPath {
        // Refused: the page ends here.
        if !self.clips_held.take(CLIP_BYTES) {
            self.stack.push_clip(ClipType::Dummy);
            return clip_path;
        }
        if let Some(clip_rect) = path_as_rect(&clip_path) {
            let cur_bbox = self.bbox();

            if cur_bbox
                .min_x()
                .is_nearly_greater_or_equal(clip_rect.min_x())
                && cur_bbox
                    .min_y()
                    .is_nearly_greater_or_equal(clip_rect.min_y())
                && cur_bbox.max_x().is_nearly_less_or_equal(clip_rect.max_x())
                && cur_bbox.max_y().is_nearly_less_or_equal(clip_rect.max_y())
            {
                self.stack.push_clip(ClipType::Dummy);
                return clip_path;
            }

            device.push_clip_rect(&clip_rect);
            self.push_bbox(clip_rect);
            self.stack.push_clip(ClipType::Real);
            return clip_path;
        }

        let bbox = clip_path.bounding_box();
        let clip = ClipPath {
            path: clip_path,
            fill,
        };
        device.push_clip_path(&clip);
        self.push_bbox(bbox);
        self.stack.push_clip(ClipType::Real);
        clip.path
    }

    pub(crate) fn pop_clip(&mut self, device: &mut dyn Device<'a>) {
        match self.stack.pop_clip() {
            Some(ClipType::Real) => {
                self.clips_held.give(CLIP_BYTES);
                device.pop_clip();
                self.pop_bbox();
            }
            Some(ClipType::Dummy) => self.clips_held.give(CLIP_BYTES),
            None => {}
        }
    }

    /// Room for `more` elements of the path. `false`: there is none, and they
    /// are not to be added.
    pub(crate) fn grow_path(&mut self, more: usize) -> bool {
        self.path_held
            .room(self.path.elements().len() + more, size_of::<PathEl>())
    }

    /// Empties the path.
    pub(crate) fn clear_path(&mut self) {
        if self.path_held.bytes() > LONG_LIST {
            self.path = BezPath::new();
            self.path_held.release();
        } else {
            self.path.truncate(0);
        }
    }

    fn pop_bbox(&mut self) {
        self.bbox.pop();
    }

    pub(crate) fn push_root_transform(&mut self) {
        self.root_transforms.push(self.ctm());
    }

    pub(crate) fn pop_root_transform(&mut self) {
        self.root_transforms.pop();
    }

    pub(crate) fn root_transform(&self) -> Affine {
        self.root_transforms
            .last()
            .copied()
            .unwrap_or(Affine::IDENTITY)
    }

    pub(crate) fn restore_state(&mut self, device: &mut dyn Device<'a>) {
        let Some(target_clips) = self.stack.restore_target_clips() else {
            return;
        };

        while self.stack.num_clips() > target_clips {
            self.pop_clip(device);
        }

        self.stack.restore();
    }

    pub(crate) fn draw_props(&self, is_stroke: bool) -> DrawProps<'a> {
        DrawProps {
            transform: self.ctm(),
            paint: self.get_paint(is_stroke),
            soft_mask: self.compositing().soft_mask.clone(),
            blend_mode: self.compositing().blend_mode,
        }
    }

    pub(crate) fn get_paint(&self, is_stroke: bool) -> Paint<'a> {
        if let Some((fill, stroke)) = &self.shape_paints {
            return if is_stroke { stroke } else { fill }.clone();
        }

        let paint = if is_stroke {
            self.stroke_paint()
        } else {
            self.fill_paint()
        };
        let data = PaintData {
            alpha: paint.alpha,
            color: paint.color.clone(),
            color_space: paint.color_space.clone(),
            pattern: paint.pattern.clone(),
            transfer_function: self.compositing().transfer_function.clone(),
        };

        if data.color_space.is_pattern() || data.pattern.is_some() {
            if let Some(mut pattern) = data.pattern {
                pattern.set_opacity(data.alpha);
                pattern.set_intent(self.compositing().intent);
                let opm = self.compositing().overprint.mode;
                pattern.set_inks(&self.settings.inks, self.overprints(is_stroke), opm);

                if let Some(tf) = &data.transfer_function {
                    pattern.set_transfer_function(tf.clone());
                }

                Paint::Pattern(Box::new(pattern))
            } else {
                Paint::Color(Color::new(ColorSpace::device_gray(), smallvec![0.0], 0.0))
            }
        } else {
            let color_space = data.color_space.with_intent(self.compositing().intent);
            let (color_space, marks) = self.settings.inks.paint(
                color_space,
                Some(&data.color),
                self.overprints(is_stroke),
                self.compositing().overprint.mode,
            );
            let mut color = Color::new(color_space, data.color, data.alpha);
            color.set_marks(marks);

            if let Some(tf) = &data.transfer_function {
                Paint::Color(color.transferred(tf))
            } else {
                Paint::Color(color)
            }
        }
    }

    fn overprints(&self, is_stroke: bool) -> bool {
        let overprint = self.compositing().overprint;
        if is_stroke {
            overprint.stroke
        } else {
            overprint.fill
        }
    }

    pub(crate) fn path(&self) -> &BezPath {
        &self.path
    }

    pub(crate) fn path_mut(&mut self) -> &mut BezPath {
        &mut self.path
    }

    pub(crate) fn sub_path_start(&self) -> &Point {
        &self.sub_path_start
    }

    pub(crate) fn sub_path_start_mut(&mut self) -> &mut Point {
        &mut self.sub_path_start
    }

    pub(crate) fn last_point(&self) -> &Point {
        &self.last_point
    }

    pub(crate) fn last_point_mut(&mut self) -> &mut Point {
        &mut self.last_point
    }

    pub(crate) fn clip_mut(&mut self) -> &mut Option<FillRule> {
        &mut self.clip
    }

    pub(crate) fn ctm(&self) -> Affine {
        *self.stack.ctm()
    }

    pub(crate) fn ctm_mut(&mut self) -> &mut Affine {
        self.stack.ctm_mut()
    }

    pub(crate) fn stroke_paint(&self) -> &PaintState<'a> {
        self.stack.stroke()
    }

    pub(crate) fn stroke_paint_mut(&mut self) -> &mut PaintState<'a> {
        self.stack.stroke_mut()
    }

    pub(crate) fn fill_paint(&self) -> &PaintState<'a> {
        self.stack.fill()
    }

    pub(crate) fn fill_paint_mut(&mut self) -> &mut PaintState<'a> {
        self.stack.fill_mut()
    }

    pub(crate) fn stroke_props(&self) -> &StrokeProps {
        self.stack.stroke_props()
    }

    pub(crate) fn stroke_props_mut(&mut self) -> &mut StrokeProps {
        self.stack.stroke_props_mut()
    }

    pub(crate) fn text_state(&self) -> &TextState<'a> {
        self.stack.text()
    }

    pub(crate) fn text_state_mut(&mut self) -> &mut TextState<'a> {
        self.stack.text_mut()
    }

    pub(crate) fn compositing(&self) -> &CompositingState<'a> {
        self.stack.compositing()
    }

    pub(crate) fn compositing_mut(&mut self) -> &mut CompositingState<'a> {
        self.stack.compositing_mut()
    }

    pub(crate) fn snapshot(&self) -> State<'a> {
        self.stack.snapshot()
    }

    pub(crate) fn pre_concat_transform(&mut self, transform: Transform) {
        self.pre_concat_affine(convert_transform(transform));
    }

    pub(crate) fn pre_concat_affine(&mut self, transform: Affine) {
        *self.ctm_mut() *= transform;
    }

    pub(crate) fn get_color_space(
        &mut self,
        resources: &Resources<'a>,
        name: &Name<'_>,
    ) -> Option<ColorSpace> {
        let cs_object = resources.get_color_space(name)?;
        let key = match &cs_object {
            Object::Array(array) => self
                .interpreter_cache
                .places
                .key(array.data(), || array.cache_key()),
            other => other.cache_key(),
        };
        self.interpreter_cache
            .object_cache
            .get_or_insert_with(key, || {
                ColorSpace::new(cs_object.clone(), &self.interpreter_cache.object_cache)
            })
    }

    /// [`ColorSpace::with_default`] under `resources`.
    pub(crate) fn device_space(
        &mut self,
        resources: &Resources<'a>,
        space: ColorSpace,
    ) -> ColorSpace {
        space.with_default(|name| self.get_color_space(resources, name))
    }

    pub(crate) fn num_states(&self) -> usize {
        self.stack.len()
    }

    pub(crate) fn nesting_depth(&self) -> u32 {
        self.nesting_depth
    }

    /// Records that `stream` is interpreted, unless it already is.
    pub(crate) fn enter_stream(&mut self, stream: ObjectIdentifier) -> bool {
        if self.active_streams.contains(&stream) {
            return false;
        }
        self.active_streams.push(stream);
        true
    }

    pub(crate) fn leave_stream(&mut self) {
        self.active_streams.pop();
    }

    pub(crate) fn begin_nested_interpretation(&mut self) -> bool {
        if self.nesting_depth >= MAX_NESTED_INTERPRETATION_DEPTH {
            return false;
        }

        self.nesting_depth += 1;

        true
    }

    pub(crate) fn end_nested_interpretation(&mut self) {
        self.nesting_depth = self.nesting_depth.saturating_sub(1);
    }

    /// Tells the sink that something the content asks for is not handed to the
    /// device.
    pub(crate) fn skipped(&self) {
        (self.settings.warning_sink)(InterpreterWarning::Skipped);
    }

    /// Tells the sink of an [`InterpreterWarning::Defaulted`].
    pub(crate) fn defaulted(&self) {
        (self.settings.warning_sink)(InterpreterWarning::Defaulted);
    }

    /// Tells the device whether what follows is hidden, and in which layers.
    pub(crate) fn announce_layers(&self, device: &mut dyn Device<'a>) {
        device.set_hidden(!self.ocg_state.is_visible());
        device.set_layers(self.ocg_state.layers());
    }

    /// Whether a stream of the document was decoded past
    /// [`InterpreterSettings::max_decoded`] and cut there, since the last call.
    pub fn take_stream_cut(&self) -> bool {
        self.xref.counters().take_cut()
    }

    pub(crate) fn fallback_font(&self) -> Option<TextStateFont<'a>> {
        self.interpreter_cache
            .font_cache
            .standard_font(StandardFont::Helvetica, &self.settings.font_resolver)
            .map(TextStateFont::Fallback)
    }

    pub(crate) fn resolve_font(&mut self, font_dict: &Dict<'a>) -> Option<TextStateFont<'a>> {
        let resolved = self.interpreter_cache.font_cache.font(
            font_dict,
            &self.settings.font_resolver,
            &self.settings.cmap_resolver,
        );

        if let Some(resolved) = resolved {
            Some(TextStateFont::Font(resolved))
        } else {
            (self.settings.warning_sink)(InterpreterWarning::UnsupportedFont);

            // A device that draws shows nothing rather than the bytes of a
            // composite font's codes.
            let composite = font_dict
                .get::<Name<'_>>(SUBTYPE)
                .is_some_and(|kind| kind.deref() == TYPE0);
            match self.fallback_font() {
                Some(TextStateFont::Fallback(font))
                    if composite && self.settings.missing_glyphs =>
                {
                    Some(TextStateFont::Unreadable(font))
                }
                other => other,
            }
        }
    }
}

pub(crate) fn path_as_rect(path: &BezPath) -> Option<Rect> {
    let points = match path.elements() {
        [
            PathEl::MoveTo(first),
            PathEl::LineTo(second),
            PathEl::LineTo(third),
            PathEl::LineTo(fourth),
            PathEl::ClosePath,
        ] => [*first, *second, *third, *fourth, *first],
        [
            PathEl::MoveTo(first),
            PathEl::LineTo(second),
            PathEl::LineTo(third),
            PathEl::LineTo(fourth),
            PathEl::LineTo(last),
        ] if first.x.is_nearly_equal(last.x) && first.y.is_nearly_equal(last.y) => {
            [*first, *second, *third, *fourth, *last]
        }
        _ => return None,
    };

    let mut previous_axis = None;
    for edge in points.windows(2) {
        let same_x = edge[0].x.is_nearly_equal(edge[1].x);
        let same_y = edge[0].y.is_nearly_equal(edge[1].y);
        if same_x == same_y || previous_axis == Some(same_x) {
            return None;
        }
        previous_axis = Some(same_x);
    }

    Some(path.fast_bounding_box())
}
