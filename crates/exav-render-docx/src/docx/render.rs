// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Server-side rasterization of a display list.

use std::sync::{Mutex, PoisonError};

use exav_render_ooxml::fonts::{FontPolicy, FontSubstitution};
use crate::docx_layout::display_list::DisplayList;
use crate::docx_raster::{
    ImageCache, ImageMap, ImageScope, RenderResources, RenderedPage, scoped_image_key,
};
use serde_json::Number;

use crate::docx::font::BackstopFonts;
use crate::docx::render_layout::display_font_chains;
use crate::docx::{Document, Error, Result};

#[cfg(any())]
std::thread_local! {
    static MODEL_RENDERS: Cell<usize> = const { Cell::new(0) };
}

pub const MAX_PIXMAP_DIM: u32 = crate::docx_raster::MAX_PAGE_DIM;
pub const MAX_PIXMAP_PIXELS: u64 = crate::docx_raster::MAX_PAGE_PIXELS;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RenderOptions {
    pub scale: f32,
    pub fonts: FontPolicy,
    /// Draws the `width` x `height` pixels from `(x, y)` of the page at
    /// `scale` over `background`, and returns them premultiplied, not as a
    /// PNG.
    pub window: Option<crate::docx_raster::Window>,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            scale: 1.0,
            fonts: FontPolicy::default(),
            window: None,
        }
    }
}

/// Caller-supplied bytes for relationship ids the display list did not already
/// carry as `data:` URLs, keyed by owning part, plus the decoded images a page
/// leaves for the next — behind a `Mutex` so the document stays `Send + Sync`.
#[derive(Default)]
pub(crate) struct ImageRegistry {
    pub(crate) entries: ImageMap,
    cache: Mutex<ImageCache>,
}

impl ImageRegistry {
}

fn validate_render_size(width: u32, height: u32) -> Result<()> {
    if width > MAX_PIXMAP_DIM || height > MAX_PIXMAP_DIM {
        return Err(Error::RenderTooLarge {
            width,
            height,
            max: MAX_PIXMAP_DIM,
        });
    }
    if u64::from(width) * u64::from(height) > MAX_PIXMAP_PIXELS {
        return Err(Error::RenderAreaTooLarge {
            width,
            height,
            max_pixels: MAX_PIXMAP_PIXELS,
        });
    }
    Ok(())
}

/// The pixel extent the raster backend would allocate, or `None` when the
/// backend rejects the number before allocating anything.
fn page_pixels(number: &Number, scale: f32) -> Option<u32> {
    let value = number.as_f64()? * f64::from(scale);
    if !value.is_finite() || value <= 0.0 {
        return None;
    }
    Some(value.ceil().min(f64::from(u32::MAX)) as u32)
}

impl Document {
    pub(crate) fn render_display_list_scaled(
        &self,
        display_list: &DisplayList,
        page_ordinal: usize,
        options: &RenderOptions,
        mut aliases: BackstopFonts,
        report: Option<Vec<FontSubstitution>>,
    ) -> Result<RenderedPage> {
        let scale = options.scale;
        if let Some(window) = options.window {
            validate_render_size(window.width, window.height)?;
        } else if let Some(page) = display_list.pages.get(page_ordinal)
            && let (Some(width), Some(height)) = (
                page_pixels(&page.width, scale),
                page_pixels(&page.height, scale),
            )
        {
            validate_render_size(width, height)?;
        }
        let mut fonts = self.fonts.lock().unwrap_or_else(PoisonError::into_inner);
        let page_report = self.prepare_display_fonts(
            &mut fonts,
            display_list,
            page_ordinal,
            options.fonts,
            report.is_none(),
            &mut aliases,
        )?;
        let mut images = self
            .images
            .cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let crate::docx::font::FontRegistry {
            store,
            chains,
            glyphs,
            ..
        } = &mut *fonts;
        let chains = display_font_chains(chains, aliases);
        let mut resources = RenderResources::new(store, &chains, &self.images.entries);
        resources.media = self.media.as_ref();
        let mut rendered = crate::docx_raster::render_page_window(
            display_list,
            page_ordinal,
            &resources,
            glyphs,
            &mut images,
            scale,
            options.window,
        )
        .map_err(Error::Render)?;
        rendered.substitutions = report.unwrap_or(page_report);
        Ok(rendered)
    }
}
