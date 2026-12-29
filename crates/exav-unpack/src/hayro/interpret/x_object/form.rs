use super::xobject_oc;
use crate::hayro::interpret::CacheKey;
use crate::hayro::interpret::budget::Held;
use crate::hayro::interpret::context::{Context, decode_content};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::util::RectExt;
use crate::hayro::interpret::{
    ClipPath, FillRule, InterpreterSettings, InterpreterWarning, interpret,
};
use crate::hayro::syntax::content::TypedIter;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::page::Resources;
use kurbo::{Affine, Rect, Shape};
use std::borrow::Cow;

/// What drawing a form counts for besides its content, in bytes: a form of a
/// few bytes that draws others may be drawn millions of times.
const DRAW_WORK: u64 = 512;

pub(crate) struct FormXObject<'a> {
    pub(crate) decoded: Cow<'a, [u8]>,
    /// The room of `decoded`: an inner form runs while this one is kept.
    _held: Held,
    pub(crate) matrix: Affine,
    /// Clips the content. Required, but a form without one is drawn, not
    /// clipped, as pdf.js does.
    pub(crate) bbox: Option<Rect>,
    is_transparency_group: bool,
    isolated: bool,
    knockout: bool,
    pub(crate) dict: Dict<'a>,
    pub(crate) resources: Option<Resources<'a>>,
    /// Which form of the file this is.
    key: u128,
}

impl<'a> FormXObject<'a> {
    pub(crate) fn new(stream: &Stream<'a>, settings: &InterpreterSettings) -> Option<Self> {
        let dict = stream.dict();

        let (decoded, held) = decode_content(stream, settings)?;
        let resources = dict.get(RESOURCES).map(Resources::new);

        let matrix = Affine::new(
            dict.get::<[f64; 6]>(MATRIX)
                .unwrap_or([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]),
        );
        let bbox = dict
            .get::<crate::hayro::syntax::object::Rect>(BBOX)
            .map(|b| b.to_kurbo());
        let group = dict.get::<Dict<'_>>(GROUP);
        let flag = |key| {
            group
                .as_ref()
                .and_then(|g| g.get::<bool>(key))
                .unwrap_or(false)
        };

        Some(Self {
            key: stream.cache_key(),
            decoded,
            _held: held,
            matrix,
            is_transparency_group: group.is_some(),
            isolated: flag(I),
            knockout: flag(K),
            bbox,
            dict: dict.clone(),
            resources,
        })
    }

    pub(crate) fn draw(
        &self,
        resources: &Resources<'a>,
        context: &mut Context<'a>,
        device: &mut dyn Device<'a>,
    ) {
        context.xref.counters().add_work(DRAW_WORK);
        if !context.admits(&self.decoded) {
            return;
        }
        if !context.begin_nested_interpretation() {
            (context.settings.warning_sink)(InterpreterWarning::ContentCut);
            return;
        }

        let has_oc = xobject_oc(&self.dict, context);

        let iter = TypedIter::new(self.decoded.as_ref());

        context.clear_path();
        context.save_state();
        context.pre_concat_affine(self.matrix);
        context.push_root_transform();

        if self.is_transparency_group {
            device.push_transparency_group(
                context.fill_paint().alpha,
                std::mem::take(&mut context.compositing_mut().soft_mask),
                std::mem::take(&mut context.compositing_mut().blend_mode),
                self.isolated,
                self.knockout,
            );

            context.fill_paint_mut().alpha = 1.0;
            context.stroke_paint_mut().alpha = 1.0;
        }

        if let Some(bbox) = self.bbox {
            device.push_clip_path(&ClipPath {
                path: context.ctm() * bbox.to_path(0.1),
                fill: FillRule::NonZero,
            });
        }

        device.begin_form(self.key);
        interpret(
            iter,
            self.resources.as_ref().unwrap_or(resources),
            context,
            device,
        );
        device.end_form();

        if self.bbox.is_some() {
            device.pop_clip();
        }

        if self.is_transparency_group {
            device.pop_transparency_group();
        }

        context.pop_root_transform();
        context.restore_state(device);

        if has_oc {
            context.ocg_state.end_marked_content();
        }

        context.end_nested_interpretation();
    }
}
