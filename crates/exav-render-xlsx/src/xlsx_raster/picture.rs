// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashMap;
use std::io::Cursor;

use exav_render_ooxml::shim::tiny_skia::{
    FilterQuality, IntRect, IntSize, Paint, Pattern, Pixmap, Rect, SpreadMode, Transform,
};
use crate::xlsx_render::DrawCmd;

use crate::xlsx_raster::{ClipSurface, reach};

/// Encoded image bytes keyed by the `asset_id` an image command carries.
pub type ImageMap<'a> = HashMap<&'a str, &'a [u8]>;

/// One decoded image.
pub const MAX_IMAGE_PIXELS: u64 = 33_554_432;
/// Every image one frame decodes.
pub const MAX_FRAME_IMAGE_PIXELS: u64 = 67_108_864;
/// One decode's source buffer plus its pixmap, at [`MAX_IMAGE_PIXELS`] of RGBA8.
const MAX_IMAGE_BYTES: u64 = 268_435_456;
/// The same, summed across one frame.
const MAX_FRAME_IMAGE_BYTES: u64 = 536_870_912;

/// The images one frame paints, each decoded once within the frame's budget.
pub(crate) struct Pictures<'a> {
    images: &'a ImageMap<'a>,
    decoded: HashMap<&'a str, Option<Pixmap>>,
    crops: HashMap<(&'a str, [i32; 4]), Option<Pixmap>>,
    pixels: u64,
    bytes: u64,
}

impl<'a> Pictures<'a> {
    pub(crate) fn new(images: &'a ImageMap<'a>) -> Self {
        Self {
            images,
            decoded: HashMap::new(),
            crops: HashMap::new(),
            pixels: 0,
            bytes: 0,
        }
    }

    /// Paints an image command; one without bytes, or that will not decode, paints nothing.
    pub(crate) fn paint(
        &mut self,
        target: &mut Pixmap,
        clip_surface: &mut ClipSurface,
        command: &DrawCmd,
    ) -> Result<(), String> {
        let DrawCmd::Image {
            x,
            y,
            w,
            h,
            asset_id,
            crop,
            clip,
        } = command
        else {
            return Ok(());
        };
        let Some((&key, &bytes)) = self.images.get_key_value(&**asset_id) else {
            return Ok(());
        };
        if !self.decoded.contains_key(key) {
            let decoded = self.decode(bytes);
            self.decoded.insert(key, decoded);
        }
        let Some(Some(image)) = self.decoded.get(key) else {
            return Ok(());
        };
        let (width, height) = (image.width() as f32, image.height() as f32);
        let kept = IntRect::from_ltrb(
            (crop.left * width).round() as i32,
            (crop.top * height).round() as i32,
            ((1.0 - crop.right) * width).round() as i32,
            ((1.0 - crop.bottom) * height).round() as i32,
        );
        let (Some(rect), Some(kept)) = (Rect::from_xywh(*x, *y, *w, *h), kept) else {
            return Ok(());
        };
        let source = if kept.width() == image.width() && kept.height() == image.height() {
            image.as_ref()
        } else {
            let edges = [kept.left(), kept.top(), kept.right(), kept.bottom()];
            let cost = u64::from(kept.width()) * u64::from(kept.height()) * 4;
            let bytes = &mut self.bytes;
            let cropped = self.crops.entry((key, edges)).or_insert_with(|| {
                if *bytes + cost > MAX_FRAME_IMAGE_BYTES {
                    return None;
                }
                let pixels = image.clone_rect(kept)?;
                *bytes += cost;
                Some(pixels)
            });
            let Some(cropped) = cropped else {
                return Ok(());
            };
            cropped.as_ref()
        };
        let paint = Paint {
            shader: Pattern::new(
                source,
                SpreadMode::Pad,
                FilterQuality::Bilinear,
                1.0,
                Transform::from_row(
                    w / source.width() as f32,
                    0.0,
                    0.0,
                    h / source.height() as f32,
                    *x,
                    *y,
                ),
            ),
            anti_alias: true,
            ..Paint::default()
        };
        match clip {
            Some(clip) => {
                let bounds = reach(rect.left(), rect.top(), rect.right(), rect.bottom(), 1.0);
                clip_surface.paint(target, *clip, bounds, |surface, transform, mask| {
                    surface.fill_rect(rect, &paint, transform, mask);
                    Ok(())
                })
            }
            None => {
                target.fill_rect(rect, &paint, Transform::identity(), None);
                Ok(())
            }
        }
    }

    /// Premultiplied pixels, or `None` past the image or frame budget.
    fn decode(&mut self, bytes: &[u8]) -> Option<Pixmap> {
        use exav_render_ooxml::shim::image::ImageDecoder as _;

        let bytes = exav_render_ooxml::ooxml_raster::png_with_end(bytes);
        let mut reader = exav_render_ooxml::shim::image::ImageReader::new(Cursor::new(bytes.as_ref()))
            .with_guessed_format()
            .ok()?;
        let mut header_limits = exav_render_ooxml::shim::image::Limits::default();
        header_limits.max_alloc =
            Some(MAX_IMAGE_BYTES.min(MAX_FRAME_IMAGE_BYTES.saturating_sub(self.bytes)));
        reader.limits(header_limits);
        let mut decoder = reader.into_decoder().ok()?;
        let (width, height) = decoder.dimensions();
        let pixels = u64::from(width) * u64::from(height);
        let cost = decoder
            .total_bytes()
            .saturating_add(pixels.saturating_mul(4));
        if pixels > MAX_IMAGE_PIXELS
            || cost > MAX_IMAGE_BYTES
            || self.pixels + pixels > MAX_FRAME_IMAGE_PIXELS
            || self.bytes + cost > MAX_FRAME_IMAGE_BYTES
        {
            return None;
        }
        self.pixels += pixels;
        self.bytes += cost;
        let mut limits = exav_render_ooxml::shim::image::Limits::default();
        limits.max_image_width = Some(width);
        limits.max_image_height = Some(height);
        limits.max_alloc = Some(cost);
        decoder.set_limits(limits).ok()?;
        let orientation = decoder.orientation().ok()?;
        let mut decoded = exav_render_ooxml::shim::image::DynamicImage::from_decoder(decoder).ok()?;
        decoded.apply_orientation(orientation);
        let size = IntSize::from_wh(decoded.width(), decoded.height())?;
        let mut data = decoded.into_rgba8().into_raw();
        exav_render_ooxml::ooxml_raster::premultiply_rgba(&mut data);
        Pixmap::from_vec(data, size)
    }
}

