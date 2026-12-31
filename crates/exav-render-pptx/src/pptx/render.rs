// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Server-side rasterization of a laid-out slide.

use std::sync::{Mutex, PoisonError};

use crate::pptx_raster::{AssetMap, GlyphCache, ImageCache, RenderResources};
use crate::pptx_render::SlideRenderer;

use crate::pptx::{Error, Presentation, Result, font_substitutions};

pub use crate::pptx_raster::{
    Background, MAX_IMAGE_BYTES, MAX_IMAGE_PIXELS, MAX_SLIDE_DIM, MAX_SLIDE_PIXELS, RenderOptions,
    RenderedSlide as RenderedPng,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PngTarget {
    pub slide: usize,
}

/// Glyph outlines and decoded assets shared across every slide one deck
/// exports. Behind `Mutex`es so a [`Presentation`] holding one stays
/// `Send + Sync`.
#[derive(Default)]
pub(crate) struct RenderCaches {
    pub(super) glyphs: Mutex<GlyphCache>,
    pub(super) images: Mutex<ImageCache>,
}

impl Presentation {
    /// Rasterizes one slide to deterministic PNG bytes. Media resolves from the
    /// package, so nothing needs registering beyond the fonts
    /// [`Presentation::register_font`] took; a picture the backend cannot draw
    /// is skipped and counted rather than failing the render. Glyph outlines and
    /// decoded images are cached on the deck.
    pub fn render_png(&self, target: PngTarget, options: &RenderOptions) -> Result<RenderedPng> {
        let (rendered, fallback) = self.render_slide_with_renderer(target.slide, options.fonts)?;
        let mut images: AssetMap<'_> = self
            .media()
            .iter()
            .map(|part| (part.part_path.as_str(), part.bytes.as_slice()))
            .collect();
        let pending: Vec<(&str, Vec<u8>)> = rendered
            .display_list
            .primitives
            .iter()
            .filter_map(|primitive| match primitive {
                crate::pptx_render::Primitive::Image {
                    asset_id: Some(id), ..
                } if id.starts_with("pending-media:") => Some(id.as_str()),
                _ => None,
            })
            .map(|id| self.media_bytes(id).map(|bytes| (id, bytes)))
            .collect::<Result<_>>()?;
        images.extend(pending.iter().map(|(id, bytes)| (*id, bytes.as_slice())));
        let shared;
        let renderer = if let Some(renderer) = &fallback {
            renderer
        } else {
            shared = self.renderer();
            &*shared
        };
        let resources = RenderResources::new(renderer.fonts(), &images)
            .with_label_font(renderer.fallback_font());
        let mut local_glyphs = GlyphCache::default();
        let mut shared_glyphs;
        let glyphs = if fallback.is_some() {
            &mut local_glyphs
        } else {
            shared_glyphs = self
                .caches()
                .glyphs
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            &mut *shared_glyphs
        };
        let mut cached_images = self
            .caches()
            .images
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut png = crate::pptx_raster::render_slide_shared(
            &rendered.display_list,
            &resources,
            options,
            glyphs,
            &mut cached_images,
        )
        .map_err(Error::Raster)?;
        png.substitutions = font_substitutions(&rendered);
        Ok(png)
    }
}

#[cfg(not(any()))]
pub(super) fn backstop_renderer() -> Result<Option<SlideRenderer>> {
    let mut renderer = SlideRenderer::new();
    for (bold, italic, bytes) in exav_render_ooxml::base_latin::faces() {
        renderer.register_fallback_font(exav_render_ooxml::base_latin::FAMILY, bold, italic, bytes)?;
    }
    Ok(Some(renderer))
}

#[cfg(any())]
pub(super) fn backstop_renderer() -> Result<Option<SlideRenderer>> {
    Ok(None)
}
