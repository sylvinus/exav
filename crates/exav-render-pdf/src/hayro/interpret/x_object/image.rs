use super::xobject_oc;
use crate::hayro::interpret::WarningSinkFn;
use crate::hayro::interpret::cache::Cache;
use crate::hayro::interpret::color::ink::{InkMode, InkPass, Marks};
use crate::hayro::interpret::color::{ColorSpace, intent_of};
use crate::hayro::interpret::context::Context;
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::interpret::state::ActiveTransferFunction;
use crate::hayro::interpret::util::hash128;
use crate::hayro::interpret::{
    BlendMode, CacheKey, Image, ImageDrawProps, RasterImage, StencilImage,
};
use crate::hayro::syntax::filter::Filter;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::{Name, Object, Stream};
use kurbo::Affine;
use moxcms::RenderingIntent;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct ImageXObject<'a> {
    width: u32,
    height: u32,
    pub(crate) color_space: Option<ColorSpace>,
    pub(crate) cache: Cache,
    pub(crate) interpolate: bool,
    pub(crate) kind: ImageKind,
    pub(crate) stream: Stream<'a>,
    pub(crate) transfer_function: Option<ActiveTransferFunction>,
    pub(crate) warning_sink: WarningSinkFn,
    /// The colour space is one the resources name, which another page may
    /// name otherwise.
    pub(crate) named_space: bool,
    /// The rendering intent `color_space` was made to convert under.
    intent: Option<RenderingIntent>,
    /// The inks `color_space` converts to.
    pass: Option<Arc<InkPass>>,
    /// What painting the image does to them.
    marks: Marks,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImageKind {
    Image,
    Mask,
    StencilMask,
}

impl ImageKind {
    fn is_mask(self) -> bool {
        self != Self::Image
    }
}

impl<'a> ImageXObject<'a> {
    pub(crate) fn new(
        stream: &Stream<'a>,
        resolve_cs: impl FnMut(&Name<'_>) -> Option<ColorSpace>,
        warning_sink: &WarningSinkFn,
        cache: &Cache,
        transfer_function: Option<ActiveTransferFunction>,
    ) -> Option<Self> {
        Self::new_inner(
            stream,
            resolve_cs,
            warning_sink,
            cache,
            ImageKind::Image,
            transfer_function,
            None,
        )
    }

    /// The mask `stream` of `picture`, as high as it if it gives no height.
    pub(crate) fn new_mask(stream: &Stream<'a>, picture: &Self) -> Option<Self> {
        Self::new_inner(
            stream,
            |_| None,
            &picture.warning_sink,
            &picture.cache,
            ImageKind::Mask,
            None,
            Some(picture.height),
        )
    }

    fn new_inner(
        stream: &Stream<'a>,
        mut resolve_cs: impl FnMut(&Name<'_>) -> Option<ColorSpace>,
        warning_sink: &WarningSinkFn,
        cache: &Cache,
        mut kind: ImageKind,
        transfer_function: Option<ActiveTransferFunction>,
        default_height: Option<u32>,
    ) -> Option<Self> {
        let dict = stream.dict();

        let is_stencil_mask = dict
            .get::<bool>(IM)
            .or_else(|| dict.get::<bool>(IMAGE_MASK))
            .unwrap_or(false);

        if is_stencil_mask {
            kind = ImageKind::StencilMask;
        }

        let mut named_space = false;
        let image_cs = if kind.is_mask() {
            Some(ColorSpace::device_gray())
        } else {
            let cs_obj = dict
                .get::<Object<'_>>(CS)
                .or_else(|| dict.get::<Object<'_>>(COLORSPACE));

            let is_indexed = matches!(&cs_obj, Some(Object::Array(a))
                if a.flex_iter().next::<Name<'_>>().is_some_and(|n| matches!(&*n, INDEXED | I)));
            let device = matches!(&cs_obj, Some(Object::Name(name))
                if ColorSpace::new_from_name(name).is_some());
            let cs = cs_obj
                .clone()
                .and_then(|c| ColorSpace::new(c, cache))
                // Against the spec, some producers name color spaces in image XObjects (#1311).
                .or_else(|| {
                    cs_obj.and_then(|c| c.into_name()).and_then(|n| {
                        named_space = true;
                        resolve_cs(&n)
                    })
                })
                .map(|cs| match device {
                    true => cs.with_default(&mut resolve_cs),
                    false => cs,
                });
            // An `Indexed` space that cannot be loaded (one that is its own
            // base) gives the samples no colours: the picture is left out, as
            // pdf.js does. A JPEG 2000 file has its own.
            if cs.is_none() && is_indexed && !stream.filters().contains(&Filter::JpxDecode) {
                return None;
            }
            cs
        };

        let interpolate = dict
            .get::<bool>(I)
            .or_else(|| dict.get::<bool>(INTERPOLATE))
            .unwrap_or(false);

        let width = dict.get::<u32>(W).or_else(|| dict.get::<u32>(WIDTH))?;
        let height = dict
            .get::<u32>(H)
            .or_else(|| dict.get::<u32>(HEIGHT))
            .or(default_height)?;

        if width == 0 || height == 0 {
            return None;
        }

        Some(Self {
            width,
            cache: cache.clone(),
            height,
            color_space: image_cs,
            warning_sink: warning_sink.clone(),
            transfer_function,
            interpolate,
            stream: stream.clone(),
            kind,
            named_space,
            intent: None,
            pass: None,
            marks: Marks::default(),
        })
    }

    pub(crate) fn draw<'b>(&self, context: &mut Context<'b>, device: &mut dyn Device<'b>) {
        let has_oc = xobject_oc(self.stream.dict(), context);
        context.announce_layers(device);

        let width = self.width as f64;
        let height = self.height as f64;

        context.save_state();
        context.pre_concat_affine(Affine::new([
            1.0 / width,
            0.0,
            0.0,
            -1.0 / height,
            0.0,
            1.0,
        ]));
        let transform = context.ctm();

        let has_alpha = self.has_mask();

        let mut soft_mask = std::mem::take(&mut context.compositing_mut().soft_mask);
        let blend_mode = std::mem::take(&mut context.compositing_mut().blend_mode);

        if has_alpha {
            soft_mask = None;
        }

        device.push_transparency_group(
            context.fill_paint().alpha,
            std::mem::take(&mut soft_mask),
            blend_mode,
            false,
            false,
        );

        // The transparency group already applies the fill alpha.
        context.fill_paint_mut().alpha = 1.0;

        let image = if self.kind.is_mask() {
            let mut image_xobject = self.clone();
            let paint = context.get_paint(false);
            image_xobject.marks = paint.marks();
            Image::Stencil(StencilImage {
                paint,
                image_xobject,
            })
        } else {
            let mut image = self.clone();
            // The picture's own `/Intent` goes before the graphics state's.
            let own = self.stream.dict().get::<Name<'_>>(INTENT);
            let intent = own
                .map(|name| intent_of(&name))
                .or(context.compositing().intent);
            image.set_intent(intent);
            image.set_inks(&context.settings.inks, context.compositing().overprint.fill);
            Image::Raster(RasterImage(image))
        };

        device.draw_image(
            image,
            ImageDrawProps {
                transform,
                soft_mask: None,
                blend_mode: BlendMode::default(),
            },
        );
        device.pop_transparency_group();

        context.restore_state(device);

        if has_oc {
            context.ocg_state.end_marked_content();
        }
    }

    fn set_intent(&mut self, intent: Option<RenderingIntent>) {
        if let Some(space) = self.color_space.take() {
            self.color_space = Some(space.with_intent(intent));
            self.intent = intent;
        }
    }

    fn set_inks(&mut self, mode: &InkMode, overprint: bool) {
        if let Some(space) = self.color_space.take() {
            let (space, marks) = mode.paint(space, None, overprint, 0);
            self.color_space = Some(space);
            self.marks = marks;
        } else if let InkMode::Survey(survey) = mode {
            survey.lock().unwrap_or_else(|e| e.into_inner()).mixed = true;
        }
        // Kept without a space too, for the one a JPEG 2000 file may give.
        if let InkMode::Pass(pass) = mode {
            self.pass = Some(pass.clone());
        }
    }

    pub(crate) fn marks(&self) -> Marks {
        self.marks
    }

    /// The same image converting to the inks of `pass`.
    pub(crate) fn to_inks(&self, pass: &Arc<InkPass>) -> Self {
        let mut made = self.with_stream(self.stream.clone());
        made.color_space = made.color_space.map(|space| space.inked(pass.clone()));
        made.pass = Some(pass.clone());
        made
    }

    /// `space`, a JPEG 2000 file's own, converting as that of the dictionary.
    pub(crate) fn inked(&self, space: ColorSpace) -> ColorSpace {
        match &self.pass {
            Some(pass) => space.inked(pass.clone()),
            None => space,
        }
    }

    /// The same image read from `stream`.
    pub(crate) fn with_stream<'b>(&self, stream: Stream<'b>) -> ImageXObject<'b> {
        ImageXObject {
            width: self.width,
            height: self.height,
            color_space: self.color_space.clone(),
            cache: self.cache.clone(),
            interpolate: self.interpolate,
            kind: self.kind,
            stream,
            transfer_function: self.transfer_function.clone(),
            warning_sink: self.warning_sink.clone(),
            named_space: self.named_space,
            intent: self.intent,
            pass: self.pass.clone(),
            marks: self.marks,
        }
    }

    pub(crate) fn width(&self) -> u32 {
        self.width
    }

    pub(crate) fn height(&self) -> u32 {
        self.height
    }

    pub(crate) fn stream(&self) -> &Stream<'a> {
        &self.stream
    }

    fn has_mask(&self) -> bool {
        let dict = self.stream.dict();

        // 0 says that the data has no mask in it.
        dict.get::<u8>(SMASK_IN_DATA).is_some_and(|v| v != 0)
            || dict.contains_key(SMASK)
            || dict.contains_key(MASK)
    }
}

impl CacheKey for ImageXObject<'_> {
    fn cache_key(&self) -> u128 {
        let mut stream = self.stream.cache_key();
        if let Some(intent) = self.intent {
            stream = (stream, intent as u128).cache_key();
        }
        // The same picture in other inks has other samples.
        if let Some(pass) = &self.pass {
            stream = (stream, hash128(&(pass.inks, &pass.spots, pass.mask))).cache_key();
        }
        if self.marks != Marks::default() {
            stream = (stream, hash128(&self.marks)).cache_key();
        }
        match &self.transfer_function {
            // The same picture under another transfer function has other
            // colours.
            Some(function) => (stream, function.cache_key()).cache_key(),
            None => stream,
        }
    }
}
