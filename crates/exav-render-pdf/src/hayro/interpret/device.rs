use crate::hayro::interpret::font::GlyphRun;
use crate::hayro::interpret::x_object::soft_mask::SoftMask;
use crate::hayro::interpret::{BlendMode, ClipPath, FillRule, Image};
use crate::hayro::interpret::{DrawMode, DrawProps, ImageDrawProps};
use crate::hayro::syntax::object::Dict;
use crate::pdf_model::Membership;
use kurbo::{BezPath, Rect, Shape};
use std::rc::Rc;

/// A trait for a device that can be used to process PDF drawing instructions.
pub trait Device<'a> {
    /// Draw a path.
    fn draw_path(&mut self, path: &BezPath, props: DrawProps<'a>, draw_mode: &DrawMode);
    /// Push a new clip path to the clip stack.
    fn push_clip_path(&mut self, clip_path: &ClipPath);
    /// Push a rectangular clip to the clip stack.
    fn push_clip_rect(&mut self, rect: &Rect) {
        self.push_clip_path(&ClipPath {
            path: rect.to_path(0.1),
            fill: FillRule::NonZero,
        });
    }
    /// Push a new transparency group to the blend stack.
    fn push_transparency_group(
        &mut self,
        opacity: f32,
        mask: Option<SoftMask<'a>>,
        blend_mode: BlendMode,
        isolated: bool,
        knockout: bool,
    );
    /// Draw a run of positioned glyphs.
    fn draw_glyph_run(
        &mut self,
        glyph_run: &GlyphRun<'_, 'a>,
        props: DrawProps<'a>,
        draw_mode: &DrawMode,
    );
    /// Draw an image.
    fn draw_image(&mut self, image: Image<'a, '_>, props: ImageDrawProps<'a>);
    /// Pop the last clip path or clip rectangle from the clip stack.
    fn pop_clip(&mut self);
    /// Pop the last transparency group from the blend stack.
    fn pop_transparency_group(&mut self);
    /// Draw a rectangle directly, without going through the general path pipeline.
    fn draw_rect(&mut self, rect: &Rect, props: DrawProps<'a>, draw_mode: &DrawMode) {
        self.draw_path(&rect.to_path(0.1), props, draw_mode);
    }
    /// Called before the content of a form XObject, `key` saying which form,
    /// and after it. What it draws again a device may keep once.
    fn begin_form(&mut self, _key: u128) {}
    /// See [`Self::begin_form`].
    fn end_form(&mut self) {}
    /// Called at the start of a marked-content sequence with its tag and property list.
    fn begin_marked_content(&mut self, _tag: &[u8], _properties: Option<&Dict<'_>>) {}
    /// Called at the end of a marked content sequence (EMC).
    fn end_marked_content(&mut self) {}
    /// Called before what is drawn, with whether it belongs to an optional
    /// content group that is hidden by default (or to a form or image whose
    /// `/OC` says so). The content is interpreted and handed to the device
    /// like any other; a device that draws for a person leaves it out.
    fn set_hidden(&mut self, _hidden: bool) {}
    /// Called with [`Self::set_hidden`]: the optional content that what follows
    /// is in, outermost first. It shows when all of them do.
    fn set_layers(&mut self, _layers: &[Rc<Membership>]) {}
}

/// A device that discards all drawing operations.
pub struct DummyDevice;

impl Device<'_> for DummyDevice {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'_>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'_>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }
    fn draw_glyph_run(&mut self, _: &GlyphRun<'_, '_>, _: DrawProps<'_>, _: &DrawMode) {}
    fn draw_image(&mut self, _: Image<'_, '_>, _: ImageDrawProps<'_>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
}
