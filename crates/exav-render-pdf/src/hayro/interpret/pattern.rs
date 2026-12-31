//! PDF patterns.

use crate::hayro::interpret::cache::Cache;
use crate::hayro::interpret::color::ink::{InkMode, InkPass, Marks};
use crate::hayro::interpret::color::{Color, ColorSpace};
use crate::hayro::interpret::context::{Context, InterpreterCache, decode_content};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::font::GlyphRun;
use crate::hayro::interpret::interpret::state::{
    ActiveTransferFunction, Overprint, PaintState, State,
};
use crate::hayro::interpret::shading::Shading;
use crate::hayro::interpret::util::{Float64Ext, RectExt, hash128};
use crate::hayro::interpret::x_object::soft_mask::SoftMask;
use crate::hayro::interpret::{
    BlendMode, CacheKey, ClipPath, DrawMode, DrawProps, Image, ImageDrawProps,
};
use crate::hayro::interpret::{FillRule, InterpreterSettings, interpret};
use crate::hayro::syntax::content::TypedIter;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::{
    BBOX, MATRIX, PAINT_TYPE, RESOURCES, SHADING, X_STEP, Y_STEP,
};
use crate::hayro::syntax::object::{Object, ObjectIdentifier, dict_or_stream};
use crate::hayro::syntax::page::Resources;
use crate::hayro::syntax::xref::XRef;
use crate::pdf_model::Membership;
use kurbo::{Affine, BezPath, Rect, Shape};
use moxcms::RenderingIntent;
use std::fmt::{Debug, Formatter};
use std::rc::Rc;
use std::sync::Arc;

/// A PDF pattern.
#[derive(Debug, Clone)]
pub enum Pattern<'a> {
    /// A shading pattern.
    Shading(ShadingPattern),
    /// A tiling pattern.
    Tiling(Box<TilingPattern<'a>>),
}

impl<'a> Pattern<'a> {
    pub(crate) fn new(
        object: Object<'a>,
        ctx: &Context<'a>,
        paint: &PaintState<'a>,
    ) -> Option<Self> {
        let mut pattern = match object {
            Object::Dict(dict) => Self::Shading(ShadingPattern::new(
                &dict,
                &ctx.interpreter_cache.object_cache,
            )?),
            Object::Stream(stream) => {
                Self::Tiling(Box::new(TilingPattern::new(stream, ctx, paint)?))
            }
            _ => return None,
        };
        // Placed in the space of the stream that sets it, wherever it is painted.
        pattern.pre_concat_transform(ctx.root_transform());
        // The steps are in units of the file's choosing: what counts is how far
        // apart the cells are placed. Closer than this they are not told apart,
        // and no end of them is drawn.
        if let Pattern::Tiling(tiling) = &pattern {
            let [a, b, c, d, _, _] = tiling.matrix.as_coeffs();
            let apart = [
                a.hypot(b) * f64::from(tiling.x_step.abs()),
                c.hypot(d) * f64::from(tiling.y_step.abs()),
            ];
            if apart.iter().any(|apart| apart.is_nearly_zero()) {
                return None;
            }
        }
        Some(pattern)
    }

    pub(crate) fn pre_concat_transform(&mut self, transform: Affine) {
        match self {
            Self::Shading(p) => {
                p.matrix = transform * p.matrix;
                let transformed_clip_path = p.shading.clip_path.clone().map(|r| p.matrix * r);
                Arc::make_mut(&mut p.shading).clip_path = transformed_clip_path;
            }
            Self::Tiling(p) => p.matrix = transform * p.matrix,
        }
    }

    /// What painting with the pattern does to the inks.
    pub(crate) fn marks(&self) -> Marks {
        match self {
            Self::Shading(p) => p.marks,
            Self::Tiling(p) => p.marks,
        }
    }

    /// Tells apart the colours of uncoloured cells that show alike.
    pub(crate) fn ink_key(&self) -> u128 {
        match self {
            Self::Shading(_) => 0,
            Self::Tiling(p) => p.stencil_color.as_ref().map_or(0, Color::ink_key),
        }
    }

    /// Has a shading paint in the inks of a pass, and says of a pattern
    /// whether it keeps what is under it. A coloured cell overprints only
    /// within itself; an uncoloured one is one paint of its colour.
    pub(crate) fn set_inks(&mut self, mode: &InkMode, overprint: bool, opm: u8) {
        if matches!(mode, InkMode::Off) {
            return;
        }
        match self {
            Self::Shading(p) => {
                let space = p.shading.color_space.clone();
                let (space, marks) = mode.paint(space, None, overprint, 0);
                p.marks = marks;
                if matches!(mode, InkMode::Pass(_)) {
                    Arc::make_mut(&mut p.shading).color_space = space;
                }
            }
            Self::Tiling(p) => {
                // A coloured cell may put anything, and overprints itself.
                p.marks = match &p.stencil_color {
                    Some(color) => {
                        let space = color.color_space().clone();
                        mode.paint(space, Some(color.components()), overprint, opm)
                            .1
                    }
                    None => Marks::default(),
                };
            }
        }
    }

    /// Has a shading convert its colours under `intent`. A tiling cell sets
    /// its own.
    pub(crate) fn set_intent(&mut self, intent: Option<RenderingIntent>) {
        if let (Self::Shading(p), Some(_)) = (self, intent) {
            Arc::make_mut(&mut p.shading).set_intent(intent);
        }
    }

    pub(crate) fn set_opacity(&mut self, opacity: f32) {
        match self {
            Self::Shading(p) => p.opacity = opacity,
            Self::Tiling(p) => p.opacity = opacity,
        }
    }

    pub(crate) fn fade(&mut self, share: f32) {
        match self {
            Self::Shading(p) => p.opacity *= share,
            Self::Tiling(p) => p.opacity *= share,
        }
    }

    pub(crate) fn set_transfer_function(&mut self, tf: ActiveTransferFunction) {
        if let Self::Shading(p) = self {
            p.transfer_function = Some(tf);
        }
    }
}

impl CacheKey for Pattern<'_> {
    fn cache_key(&self) -> u128 {
        match self {
            Self::Shading(p) => p.cache_key(),
            Self::Tiling(p) => p.cache_key(),
        }
    }
}

/// A shading pattern.
#[derive(Clone, Debug)]
pub struct ShadingPattern {
    /// The underlying shading of the pattern.
    pub shading: Arc<Shading>,
    /// A transformation matrix to apply prior to rendering.
    pub matrix: Affine,
    /// An additional opacity to apply to the shading pattern.
    pub opacity: f32,
    /// An optional transfer function to apply to the shading's output colors.
    pub transfer_function: Option<ActiveTransferFunction>,
    /// What painting it does to the inks.
    pub marks: Marks,
}

impl ShadingPattern {
    /// The pattern in the three inks of `pass` in place of RGB.
    pub fn inked(&self, pass: &Arc<InkPass>) -> Self {
        let mut made = self.clone();
        let shading = Arc::make_mut(&mut made.shading);
        shading.color_space = shading.color_space.clone().inked(pass.clone());
        made
    }

    pub(crate) fn new(dict: &Dict<'_>, cache: &Cache) -> Option<Self> {
        let shading = dict.get::<Object<'_>>(SHADING).and_then(|o| {
            let (dict, stream) = dict_or_stream(&o)?;

            Shading::new(dict, stream, cache)
        })?;
        let matrix = dict
            .get::<[f64; 6]>(MATRIX)
            .map(Affine::new)
            .unwrap_or_default();

        Some(Self {
            shading: Arc::new(shading),
            opacity: 1.0,
            matrix,
            transfer_function: None,
            marks: Marks::default(),
        })
    }
}

impl CacheKey for ShadingPattern {
    fn cache_key(&self) -> u128 {
        hash128(&(
            self.shading.cache_key(),
            self.shading.background.is_some(),
            self.transfer_function.as_ref().map(CacheKey::cache_key),
            self.matrix.cache_key(),
            self.opacity.to_bits(),
            self.marks,
        ))
    }
}

/// A tiling pattern.
#[derive(Clone)]
pub struct TilingPattern<'a> {
    cache_key: u128,
    /// The bbox of the tiling pattern.
    pub bbox: Rect,
    /// The step in the x direction.
    pub x_step: f32,
    /// The step in the y direction.
    pub y_step: f32,
    /// A transformation to apply prior to rendering.
    pub matrix: Affine,
    /// An additional opacity to apply to the pattern cell as a whole.
    pub opacity: f32,
    stream: Stream<'a>,
    stencil_color: Option<Color>,
    overprint: Overprint,
    marks: Marks,
    resources: Resources<'a>,
    pub(crate) cache: InterpreterCache<'a>,
    pub(crate) settings: InterpreterSettings,
    pub(crate) xref: &'a XRef<'a>,
    nesting_depth: u32,
    active_streams: Vec<ObjectIdentifier>,
}

impl Debug for TilingPattern<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("TilingPattern")
    }
}

impl<'a> TilingPattern<'a> {
    pub(crate) fn new(
        stream: Stream<'a>,
        ctx: &Context<'a>,
        paint: &PaintState<'a>,
    ) -> Option<Self> {
        let cache_key = stream.cache_key();
        let dict = stream.dict();

        let bbox = dict
            .get::<crate::hayro::syntax::object::Rect>(BBOX)?
            .to_kurbo();
        let x_step = dict.get::<f32>(X_STEP)?;
        let y_step = dict.get::<f32>(Y_STEP)?;

        if x_step == 0.0 || y_step == 0.0 || bbox.is_zero_area() {
            return None;
        }

        let is_color = dict.get::<u8>(PAINT_TYPE)? == 1;
        let matrix = dict
            .get::<[f64; 6]>(MATRIX)
            .map(Affine::new)
            .unwrap_or_default();

        let stencil_color = (!is_color).then(|| {
            let cs = paint
                .color_space
                .pattern_cs()
                .unwrap_or_else(ColorSpace::device_gray);
            Color::new(cs, paint.color.clone(), 1.0)
        });
        let nesting_depth = ctx.nesting_depth().saturating_add(1);
        let resources = Resources::new(dict.get(RESOURCES).unwrap_or_default());
        // An uncoloured cell is painted as the shape it colours is; a
        // coloured one says its own.
        let overprint = (!is_color).then(|| ctx.compositing().overprint);

        Some(Self {
            overprint: overprint.unwrap_or_default(),
            marks: Marks::default(),
            cache_key,
            bbox,
            x_step,
            y_step,
            matrix,
            opacity: 1.0,
            stencil_color,
            stream,
            settings: ctx.settings.clone(),
            resources,
            cache: ctx.interpreter_cache.clone(),
            xref: ctx.xref,
            nesting_depth,
            active_streams: ctx.active_streams.clone(),
        })
    }

    /// Interpret the contents of the pattern into the given device.
    pub fn interpret(&self, device: &mut dyn Device<'a>, initial_transform: Affine) -> Option<()> {
        if self.nesting_depth > crate::hayro::interpret::context::MAX_NESTED_INTERPRETATION_DEPTH {
            return None;
        }

        let mut state = State::new(initial_transform);
        // An uncolored pattern is painted in the colour it was set with.
        if let Some(color) = &self.stencil_color {
            state.fill.color_space = color.color_space().clone();
            state.fill.color = color.components().iter().copied().collect();
            state.stroke = state.fill.clone();
        }
        state.compositing.overprint = self.overprint;

        let mut context = Context::new_with(
            state.ctm,
            initial_transform.transform_rect_bbox(self.bbox),
            &self.cache,
            self.xref,
            self.settings.clone(),
            state,
            self.nesting_depth,
        );
        context.active_streams = self.active_streams.clone();
        if !context.enter_stream(self.stream.obj_id()) {
            context.skipped();
            return None;
        }
        context.is_uncolored = self.stencil_color.is_some();

        let (decoded, _held) = decode_content(&self.stream, &self.settings)?;
        if !context.admits(&decoded) {
            return None;
        }
        let iter = TypedIter::new(decoded.as_ref());

        let clip_path = ClipPath {
            path: initial_transform * self.bbox.to_path(0.1),
            fill: FillRule::NonZero,
        };
        device.push_clip_path(&clip_path);

        if self.stencil_color.is_some() {
            let mut device = UncoloredDevice(device);
            interpret(iter, &self.resources, &mut context, &mut device);
        } else {
            interpret(iter, &self.resources, &mut context, device);
        }

        device.pop_clip();

        Some(())
    }
}

impl CacheKey for TilingPattern<'_> {
    fn cache_key(&self) -> u128 {
        let color = self.stencil_color.as_ref().map(|c| c.to_rgba().to_rgba8());
        hash128(&(
            self.cache_key,
            self.matrix.cache_key(),
            self.opacity.to_bits(),
            color,
            self.marks,
            self.overprint.fill,
            self.overprint.stroke,
            self.overprint.mode,
        ))
    }
}

/// The device of an uncolored pattern, where only stencil images are painted.
struct UncoloredDevice<'b, 'a>(&'b mut dyn Device<'a>);

impl<'a> Device<'a> for UncoloredDevice<'_, 'a> {
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, draw_mode: &DrawMode) {
        self.0.draw_path(path, props, draw_mode);
    }

    fn draw_rect(&mut self, rect: &Rect, props: DrawProps<'a>, draw_mode: &DrawMode) {
        self.0.draw_rect(rect, props, draw_mode);
    }

    fn push_clip_path(&mut self, clip_path: &ClipPath) {
        self.0.push_clip_path(clip_path);
    }

    fn push_clip_rect(&mut self, rect: &Rect) {
        self.0.push_clip_rect(rect);
    }

    fn push_transparency_group(
        &mut self,
        opacity: f32,
        mask: Option<SoftMask<'a>>,
        blend_mode: BlendMode,
        isolated: bool,
        knockout: bool,
    ) {
        self.0
            .push_transparency_group(opacity, mask, blend_mode, isolated, knockout);
    }

    fn draw_glyph_run(
        &mut self,
        glyph_run: &GlyphRun<'_, 'a>,
        props: DrawProps<'a>,
        draw_mode: &DrawMode,
    ) {
        self.0.draw_glyph_run(glyph_run, props, draw_mode);
    }

    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>) {
        if matches!(image, Image::Stencil(_)) {
            self.0.draw_image(image, props);
        }
    }

    fn pop_clip(&mut self) {
        self.0.pop_clip();
    }

    fn pop_transparency_group(&mut self) {
        self.0.pop_transparency_group();
    }

    fn set_hidden(&mut self, hidden: bool) {
        self.0.set_hidden(hidden);
    }

    fn set_layers(&mut self, layers: &[Rc<Membership>]) {
        self.0.set_layers(layers);
    }
}
