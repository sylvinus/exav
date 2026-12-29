// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-office's UPSTREAM.md.
//! Native raster backend: paints a slide display list to a png via tiny-skia.
//! Server-side twin of the browser's canvas backend.

#[cfg(any())]
compile_error!("betteroffice-pptx-raster is server-side only");

mod blur;
mod font;
use exav_office_base::ooxml_raster::svg;

pub use font::GlyphCache;
pub use svg::{
    MAX_SVG_ATTRIBUTES, MAX_SVG_BYTES, MAX_SVG_COLLECT_WORK, MAX_SVG_DEPTH,
    MAX_SVG_ELEMENT_ATTRIBUTES, MAX_SVG_EXPANDED_BYTES, MAX_SVG_EXPANDED_NODES,
    MAX_SVG_GRADIENT_STOPS, MAX_SVG_INHERIT_WORK, MAX_SVG_LAYER_DEPTH, MAX_SVG_NAMESPACES,
    MAX_SVG_NODES, MAX_SVG_OVERDRAW, MAX_SVG_PAINT_BYTES, MAX_SVG_PATH_BYTES, MAX_SVG_RASTER_DIM,
    MAX_SVG_RENDER_WORK, MAX_SVG_SANITIZED_BYTES, MAX_SVG_SELECTOR_BYTES, MAX_SVG_SELECTOR_PARTS,
    MAX_SVG_STROKE_SPAN, MAX_SVG_STROKE_VERBS, MAX_SVG_STYLE_COPIES, MAX_SVG_STYLE_RULES,
    MAX_SVG_STYLE_WORK, MAX_SVG_VALUE_BYTES, SVG_MEMORY_ENVELOPE, SVG_TIME_ENVELOPE, SvgRefusal,
};

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::io::Cursor;
use std::sync::Arc;

use exav_office_base::ooxml_drawingml::GeometryPathCommand;
use exav_office_base::ooxml_raster::{clip_dashed_polyline, clipped_dash_outline, encode_png, stroke_path_length};
use exav_office_base::ooxml_text::{FontId, FontStore};
use crate::pptx_render::{
    GradientType, ImageCrop, ImageDestination, ImageTile, Paint as SlidePaint, Primitive,
    Shadow as SlideShadow, Stroke as SlideStroke, StrokeEnd, SurfaceDisplayList,
    Transform as SlideTransform,
};
use exav_office_base::shim::tiny_skia::{
    Color, ColorU8, FillRule, FilterQuality, GradientStop, IntRect, IntSize, LinearGradient, Mask,
    Paint, Path, PathBuilder, Pattern, Pixmap, PixmapPaint, Point, RadialGradient, Rect, Shader,
    SpreadMode, Stroke, StrokeDash, Transform,
};

/// Media bytes keyed by the `asset_id` an image primitive carries — an OPC part
/// path such as `ppt/media/image1.png`. Unlike a DOCX relationship id, that path
/// is already package-absolute, so no scoping key is needed. Entries borrow the
/// package, so building one costs pointers rather than a copy of every picture.
pub type AssetMap<'a> = HashMap<&'a str, &'a [u8]>;

/// One rendered slide's longest side.
pub const MAX_SLIDE_DIM: u32 = 16_384;
/// One rendered slide's surface.
pub const MAX_SLIDE_PIXELS: u64 = 16_777_216;
/// One decoded image, at twice the surface a slide may allocate.
pub const MAX_IMAGE_PIXELS: u64 = 33_554_432;
/// Render work all of one slide's SVG and metafile pictures may spend
/// together: twice what one picture may, about two seconds.
pub const MAX_SLIDE_SVG_WORK: u64 = 2 * MAX_SVG_RENDER_WORK;
/// Every image decoded for one slide, at four times that surface.
pub const MAX_SLIDE_IMAGE_PIXELS: u64 = 67_108_864;
/// One decoded image's source buffer plus the pixmap it converts to, at
/// [`MAX_IMAGE_PIXELS`] of RGBA8.
pub const MAX_IMAGE_BYTES: u64 = 268_435_456;
/// The same, summed across every image one slide decodes.
pub const MAX_SLIDE_IMAGE_BYTES: u64 = 536_870_912;
/// Decoded pixmaps one [`ImageCache`] retains, at the bytes one slide's decodes
/// may cost. Past the cap the oldest insertion evicts first.
const MAX_CACHED_IMAGE_BYTES: u64 = MAX_SLIDE_IMAGE_BYTES;
/// Scratch pixels every shadow on one slide may blur between them, eight full surfaces.
/// A slide may carry 100_000 shapes and each shadow blurs its own buffer six times over.
pub const MAX_SHADOW_PIXELS: u64 = 134_217_728;

const PLACEHOLDER_STROKE: &str = "#8a94a6";
const PLACEHOLDER_LABEL: &str = "#5d6675";
const PLACEHOLDER_LABEL_PX: f32 = 12.0;

/// Fonts and media the display list refers to by id.
pub struct RenderResources<'a> {
    pub fonts: &'a FontStore,
    pub images: &'a AssetMap<'a>,
    /// Face for placeholder labels. Without one the dashed box still draws, but
    /// its label does not.
    pub label_font: Option<FontId>,
}

impl<'a> RenderResources<'a> {
    pub fn new(fonts: &'a FontStore, images: &'a AssetMap<'a>) -> Self {
        Self {
            fonts,
            images,
            label_font: None,
        }
    }

    pub fn with_label_font(mut self, font: Option<FontId>) -> Self {
        self.label_font = font;
        self
    }
}

/// What fills the pixels the slide's own primitives leave uncovered.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Background {
    /// Opaque white under the display list's own background — what the editor
    /// shows.
    #[default]
    Slide,
    /// Fully transparent, so the slide composites onto whatever is behind it.
    Transparent,
    /// A solid color under the display list's own background.
    Color(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct RenderOptions {
    /// Output scale, e.g. `2.0` for hidpi. The display list stays in CSS px;
    /// only the pixmap and its transform grow.
    pub scale: f32,
    pub background: Background,
    /// Scratch pixels every shadow on the slide may blur between them.
    pub max_shadow_pixels: u64,
    /// Whether a render with no face for a family draws the built-in one or fails.
    pub fonts: exav_office_base::fonts::FontPolicy,
    /// Draws the `width` x `height` pixels from `(x, y)` of the slide at
    /// `scale`, and returns them premultiplied, not as a PNG.
    pub window: Option<(f32, f32, u32, u32)>,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            scale: 1.0,
            background: Background::default(),
            max_shadow_pixels: MAX_SHADOW_PIXELS,
            fonts: exav_office_base::fonts::FontPolicy::default(),
            window: None,
        }
    }
}

/// Png bytes plus what the render could not draw.
#[derive(Clone, PartialEq, Eq)]
pub struct RenderedSlide {
    pub bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    /// Images whose bytes were missing, undecodable, or over budget. These are
    /// skipped and counted rather than failing the render.
    pub skipped_images: usize,
    /// The skipped images that named a picture part, leaving out frames with
    /// no image to draw.
    pub unavailable_images: usize,
    /// Stand-in faces drawn for requested families; filled by the facade.
    pub substitutions: Vec<exav_office_base::fonts::FontSubstitution>,
}

impl std::fmt::Debug for RenderedSlide {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenderedSlide")
            .field("width", &self.width)
            .field("height", &self.height)
            .field("bytes", &self.bytes.len())
            .field("skipped_images", &self.skipped_images)
            .field("unavailable_images", &self.unavailable_images)
            .finish()
    }
}

/// Paint a slide display list and encode it as png bytes.
pub fn render_png(
    dl: &SurfaceDisplayList,
    resources: &RenderResources<'_>,
) -> Result<Vec<u8>, String> {
    let mut glyphs = GlyphCache::default();
    Ok(render_slide_cached(dl, resources, &RenderOptions::default(), &mut glyphs)?.bytes)
}

/// Paint a slide display list at `options.scale`.
pub fn render_slide(
    dl: &SurfaceDisplayList,
    resources: &RenderResources<'_>,
    options: &RenderOptions,
) -> Result<RenderedSlide, String> {
    let mut glyphs = GlyphCache::default();
    render_slide_cached(dl, resources, options, &mut glyphs)
}

/// The same, reusing glyph outlines an earlier slide extracted. The cache binds
/// to the font store that fills it and refuses any other.
pub fn render_slide_cached(
    dl: &SurfaceDisplayList,
    resources: &RenderResources<'_>,
    options: &RenderOptions,
    glyphs: &mut GlyphCache,
) -> Result<RenderedSlide, String> {
    render_slide_shared(dl, resources, options, glyphs, &mut ImageCache::default())
}

/// The same, also sharing decoded assets across slides through `images`.
pub fn render_slide_shared(
    dl: &SurfaceDisplayList,
    resources: &RenderResources<'_>,
    options: &RenderOptions,
    glyphs: &mut GlyphCache,
    images: &mut ImageCache,
) -> Result<RenderedSlide, String> {
    if !options.scale.is_finite() || options.scale <= 0.0 {
        return Err("render scale must be finite and positive".to_string());
    }
    if resources.fonts.font_count() == 0 && dl.has_glyphs() {
        return Err(crate::pptx_render::RenderError::NoFont.to_string());
    }
    let (width, height) = match options.window {
        Some((.., width, height)) => (width, height),
        None => (
            surface_dimension(dl.width, options.scale, "slide width")?,
            surface_dimension(dl.height, options.scale, "slide height")?,
        ),
    };
    if width > MAX_SLIDE_DIM || height > MAX_SLIDE_DIM {
        return Err(format!(
            "slide is {width}x{height}px, past the {MAX_SLIDE_DIM}px limit"
        ));
    }
    if u64::from(width) * u64::from(height) > MAX_SLIDE_PIXELS {
        return Err(format!(
            "slide is {width}x{height}px, past the {MAX_SLIDE_PIXELS}px limit"
        ));
    }

    let mut pixmap = Pixmap::new(width, height).ok_or("invalid pixmap size".to_string())?;
    match &options.background {
        Background::Slide => pixmap.fill(Color::WHITE),
        Background::Transparent => pixmap.fill(Color::TRANSPARENT),
        Background::Color(color) => pixmap.fill(parse_color(color)?),
    }

    let base = match options.window {
        Some((x, y, ..)) => {
            Transform::from_row(options.scale, 0.0, 0.0, options.scale, -x, -y)
        }
        None => Transform::from_scale(options.scale, options.scale),
    };
    if let Some(background) = &dl.background {
        let rect = frame_rect(0.0, 0.0, dl.width, dl.height)?;
        let paint = shader_paint(background, 0.0, 0.0, dl.width, dl.height)?;
        pixmap.fill_rect(rect, &paint, base, None);
    }

    let mut painter = Painter {
        pixmap: &mut pixmap,
        scale: options.scale,
        resources,
        glyphs,
        images,
        image_budget: ImageBudget::default(),
        asset_hashes: HashMap::new(),
        refused: HashSet::new(),
        shape_clip_cache: None,
        skipped_images: 0,
        unavailable_images: 0,
        shadow_pixels: 0,
        max_shadow_pixels: options.max_shadow_pixels,
    };
    for primitive in &dl.primitives {
        if painter.paint(primitive, base, None).is_err() {
            painter.skipped_images += 1;
            exav_office_base::shim::guard::left_out(exav_office_base::shim::guard::Reason::LeftOut);
        }
    }
    let skipped_images = painter.skipped_images;
    let unavailable_images = painter.unavailable_images;

    Ok(RenderedSlide {
        bytes: if options.window.is_some() {
            pixmap.data().to_vec()
        } else {
            encode_png(pixmap, width, height)?
        },
        width,
        height,
        skipped_images,
        unavailable_images,
        substitutions: Vec::new(),
    })
}

struct ShadowGeometry<'a> {
    path: Path,
    commands: &'a [GeometryPathCommand],
    fill: bool,
    stroke: Option<&'a SlideStroke>,
}

fn shadow_geometry<'a>(
    shadow: &'a SlideShadow,
    path: &Path,
    commands: &'a [GeometryPathCommand],
    stroke: Option<&'a SlideStroke>,
    [x, y, w, h]: [f32; 4],
) -> Vec<ShadowGeometry<'a>> {
    if shadow.paths.is_empty() {
        return vec![ShadowGeometry {
            path: path.clone(),
            commands,
            fill: true,
            stroke,
        }];
    }
    shadow
        .paths
        .iter()
        .filter_map(|part| {
            Some(ShadowGeometry {
                path: geometry_path(&part.path, x, y, w, h)?,
                commands: &part.path,
                fill: part.fill,
                stroke: part.stroke.as_ref(),
            })
        })
        .collect()
}

fn shadow_bounds(paths: &[ShadowGeometry<'_>], placed: Transform) -> Option<Rect> {
    let mut bounds: Option<Rect> = None;
    for part in paths {
        let Some(path) = part.path.clone().transform(placed) else {
            continue;
        };
        let next = path.bounds();
        bounds = Some(match bounds {
            None => next,
            Some(previous) => Rect::from_ltrb(
                previous.left().min(next.left()),
                previous.top().min(next.top()),
                previous.right().max(next.right()),
                previous.bottom().max(next.bottom()),
            )?,
        });
    }
    bounds
}

fn stroke_end_reach(end: Option<&StrokeEnd>) -> f32 {
    end.filter(|end| {
        matches!(
            end.kind.as_str(),
            "triangle" | "stealth" | "arrow" | "diamond" | "oval"
        )
    })
    .map_or(0.0, |end| end.width.max(end.length))
}

fn shadow_reach(paths: &[ShadowGeometry<'_>], shadow: &SlideShadow, scale: f32) -> f32 {
    paths
        .iter()
        .filter_map(|part| part.stroke)
        .map(|stroke| {
            stroke
                .width
                .max(stroke_end_reach(stroke.head_end.as_ref()))
                .max(stroke_end_reach(stroke.tail_end.as_ref()))
        })
        .fold(0.0, f32::max)
        * scale
        * shadow.scale_x.abs().max(shadow.scale_y.abs())
        * 2.0
}

fn surface_dimension(value: f32, scale: f32, label: &str) -> Result<u32, String> {
    let scaled = value * scale;
    if !scaled.is_finite() || scaled <= 0.0 {
        return Err(format!("{label} must be finite and positive"));
    }
    Ok((scaled.ceil() as u32).max(1))
}

struct Painter<'a, 'b> {
    pixmap: &'a mut Pixmap,
    scale: f32,
    shadow_pixels: u64,
    max_shadow_pixels: u64,
    resources: &'a RenderResources<'b>,
    glyphs: &'a mut GlyphCache,
    images: &'a mut ImageCache,
    image_budget: ImageBudget,
    asset_hashes: HashMap<String, u64>,
    refused: HashSet<ImageKey>,
    shape_clip_cache: Option<ShapeClipCache>,
    skipped_images: usize,
    unavailable_images: usize,
}

struct ShapeClipCache {
    commands: Vec<GeometryPathCommand>,
    frame: [f32; 4],
    transform: Transform,
    mask: Arc<Mask>,
}

impl Painter<'_, '_> {
    fn paint(
        &mut self,
        primitive: &Primitive,
        base: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let transform = base.pre_concat(local_transform(primitive));
        match primitive {
            Primitive::Shape {
                x,
                y,
                w,
                h,
                geometry,
                path,
                fill,
                stroke,
                clip: shape_clip,
                even_odd,
                shadow,
                ..
            } => self.paint_shape(
                *x,
                *y,
                *w,
                *h,
                geometry,
                path,
                fill.as_ref(),
                stroke.as_ref(),
                shadow.as_ref(),
                transform,
                clip,
                shape_clip.as_deref(),
                *even_odd,
            ),
            Primitive::Image {
                x,
                y,
                w,
                h,
                asset_id,
                effects,
                crop,
                destination,
                tile,
                path,
                stroke,
                shadow,
                ..
            } => self.paint_image(
                *x,
                *y,
                *w,
                *h,
                asset_id.as_deref(),
                effects,
                *crop,
                *destination,
                *tile,
                path.as_deref(),
                stroke.as_ref(),
                shadow.as_ref(),
                transform,
                clip,
            ),
            Primitive::TextBox {
                x,
                y,
                w,
                h,
                lines,
                overflow,
                ..
            } => {
                if lines.is_empty() {
                    return Ok(());
                }
                let inner = if *overflow {
                    None
                } else {
                    let Some(inner) = self.clipped(clip, *x, *y, *w, *h, transform)? else {
                        return Ok(());
                    };
                    Some(inner)
                };
                font::paint_lines(
                    self.pixmap,
                    self.resources,
                    self.glyphs,
                    lines,
                    transform,
                    inner.as_ref().or(clip),
                )
            }
            Primitive::Placeholder {
                x, y, w, h, label, ..
            } => self.paint_placeholder(*x, *y, *w, *h, label.as_deref(), transform, clip),
            Primitive::Chart {
                x,
                y,
                w,
                h,
                primitives,
                ..
            }
            | Primitive::Table {
                x,
                y,
                w,
                h,
                primitives,
                ..
            } => {
                let Some(inner) = self.clipped(clip, *x, *y, *w, *h, transform)? else {
                    return Ok(());
                };
                for child in primitives {
                    self.paint(child, transform, Some(&inner))?;
                }
                Ok(())
            }
        }
    }

    /// The clip a child paints under: `clip` narrowed to this primitive's box.
    /// `None` means the box lands off the surface, so nothing inside it can
    /// draw and the mask is never allocated.
    fn clipped(
        &self,
        clip: Option<&Mask>,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        transform: Transform,
    ) -> Result<Option<Mask>, String> {
        let Ok(rect) = frame_rect(x, y, w, h) else {
            return Ok(None);
        };
        self.clipped_path(clip, PathBuilder::from_rect(rect), transform)
    }

    fn clipped_path(
        &self,
        clip: Option<&Mask>,
        path: Path,
        transform: Transform,
    ) -> Result<Option<Mask>, String> {
        let Some(path) = path.transform(transform) else {
            return Ok(None);
        };
        let bounds = path.bounds();
        let (width, height) = (self.pixmap.width() as f32, self.pixmap.height() as f32);
        if bounds.right() <= 0.0
            || bounds.bottom() <= 0.0
            || bounds.left() >= width
            || bounds.top() >= height
        {
            return Ok(None);
        }
        let mut mask = match clip {
            Some(existing) => existing.clone(),
            None => Mask::new(self.pixmap.width(), self.pixmap.height())
                .ok_or("invalid clip mask size".to_string())?,
        };
        // The path already carries the transform, so the mask takes identity.
        let Some((path, placed)) = exav_office_base::ooxml_raster::fill_geometry(&path, Transform::identity()) else {
            mask.clear();
            return Ok(Some(mask));
        };
        if clip.is_some() {
            mask.intersect_path(&path, FillRule::Winding, true, placed);
        } else {
            mask.fill_path(&path, FillRule::Winding, true, placed);
        }
        Ok(Some(mask))
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_shape(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        geometry: &str,
        commands: &[GeometryPathCommand],
        fill: Option<&SlidePaint>,
        stroke: Option<&SlideStroke>,
        shadow: Option<&SlideShadow>,
        transform: Transform,
        clip: Option<&Mask>,
        shape_clip: Option<&[GeometryPathCommand]>,
        even_odd: bool,
    ) -> Result<(), String> {
        let Some(path) = geometry_path(commands, x, y, w, h) else {
            return Ok(());
        };
        let mask = if let Some(commands) = shape_clip {
            let frame = [x, y, w, h];
            if clip.is_none()
                && let Some(cached) = &self.shape_clip_cache
                && cached.commands == commands
                && cached.frame == frame
                && cached.transform == transform
            {
                Some(cached.mask.clone())
            } else {
                let Some(path) = geometry_path(commands, x, y, w, h) else {
                    return Ok(());
                };
                let Some(mask) = self.clipped_path(clip, path, transform)? else {
                    return Ok(());
                };
                let mask = Arc::new(mask);
                if clip.is_none() {
                    self.shape_clip_cache = Some(ShapeClipCache {
                        commands: commands.to_vec(),
                        frame,
                        transform,
                        mask: mask.clone(),
                    });
                }
                Some(mask)
            }
        } else {
            None
        };
        let clip = mask.as_deref().or(clip);
        let rule = if even_odd {
            FillRule::EvenOdd
        } else {
            FillRule::Winding
        };
        let is_connector = matches!(
            geometry,
            "line"
                | "straightConnector1"
                | "bentConnector2"
                | "bentConnector3"
                | "bentConnector4"
                | "bentConnector5"
                | "curvedConnector2"
                | "curvedConnector3"
                | "curvedConnector4"
                | "curvedConnector5"
        );
        if let Some(shadow) = shadow {
            self.paint_shadow(
                x,
                y,
                w,
                h,
                &path,
                commands,
                fill,
                stroke,
                shadow,
                is_connector,
                transform,
                clip,
            )?;
        }
        if let Some(fill) = fill {
            let paint = shader_paint(fill, x, y, w, h)?;
            let mut target = self.pixmap.as_mut();
            exav_office_base::ooxml_raster::fill_path(&mut target, &path, &paint, rule, transform, clip);
        }
        if let Some(stroke) = stroke {
            self.stroke_path(&path, stroke, [x, y, w, h], transform, clip)?;
            paint_line_ends(
                self.pixmap,
                commands,
                stroke,
                [x, y, w, h],
                is_connector,
                transform,
                clip,
            )?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_image(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        asset_id: Option<&str>,
        effects: &[crate::pptx_render::ImageEffect],
        crop: ImageCrop,
        destination: Option<ImageDestination>,
        tile: Option<ImageTile>,
        commands: Option<&[GeometryPathCommand]>,
        stroke: Option<&SlideStroke>,
        shadow: Option<&SlideShadow>,
        transform: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let Ok(frame) = frame_rect(x, y, w, h) else {
            return Ok(());
        };
        let outline = match commands {
            Some(commands) => geometry_path(commands, x, y, w, h),
            None => Some(PathBuilder::from_rect(frame)),
        };
        let Some(outline) = outline else {
            return Ok(());
        };
        let (kept_x, kept_y) = crop.kept();
        let destination = destination.map_or(Some(frame), |rect| {
            Rect::from_xywh(rect.x, rect.y, rect.w, rect.h)
        });
        let bounded = !crop.is_whole() || commands.is_some();
        let mut mask = None;
        let mut decoded: Option<(Arc<Pixmap>, Transform)> = None;
        if let Some(destination) = destination.filter(|_| kept_x > 0.0 && kept_y > 0.0) {
            if bounded {
                let Some(bound) = self.clipped_path(clip, outline.clone(), transform)? else {
                    return Ok(());
                };
                mask = Some(bound);
            }
            match asset_id.and_then(|asset_id| self.decode(asset_id, effects)) {
                Some(DecodedImage {
                    pixmap: source,
                    intrinsic,
                }) => {
                    let tiled = tile.and_then(|tile| {
                        tiled_fill(
                            &source,
                            intrinsic,
                            crop,
                            tile,
                            destination.width(),
                            destination.height(),
                            self.scale,
                        )
                    });
                    if let Some(surface) = tiled {
                        let fit = Transform::from_row(
                            destination.width() / surface.width() as f32,
                            0.0,
                            0.0,
                            destination.height() / surface.height() as f32,
                            destination.x(),
                            destination.y(),
                        );
                        decoded = Some((Arc::new(surface), fit));
                    } else {
                        let fit = Transform::from_row(
                            destination.width() / (source.width() as f32 * kept_x),
                            0.0,
                            0.0,
                            destination.height() / (source.height() as f32 * kept_y),
                            destination.x() - crop.left * destination.width() / kept_x,
                            destination.y() - crop.top * destination.height() / kept_y,
                        );
                        decoded = Some((source, fit));
                    }
                }
                None => {
                    self.skipped_images += 1;
                    self.unavailable_images += usize::from(asset_id.is_some());
                }
            }
        }
        if let Some(shadow) = shadow {
            self.paint_image_shadow(
                [x, y, w, h],
                &outline,
                decoded.clone(),
                bounded,
                stroke,
                shadow,
                transform,
                clip,
            )?;
        }
        if let Some((source, fit)) = &decoded {
            self.pixmap.draw_pixmap(
                0,
                0,
                (**source).as_ref(),
                &PixmapPaint {
                    quality: FilterQuality::Bicubic,
                    ..PixmapPaint::default()
                },
                transform.pre_concat(*fit),
                mask.as_ref().or(clip),
            );
        }
        if let Some(stroke) = stroke {
            self.stroke_path(&outline, stroke, [x, y, w, h], transform, clip)?;
        }
        Ok(())
    }

    /// A picture's shadow is the silhouette of its alpha, not of its frame.
    #[allow(clippy::too_many_arguments)]
    fn paint_image_shadow(
        &mut self,
        bounds: [f32; 4],
        outline: &Path,
        decoded: Option<(Arc<Pixmap>, Transform)>,
        bounded: bool,
        stroke: Option<&SlideStroke>,
        shadow: &SlideShadow,
        transform: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let color = parse_color(&shadow.color)?;
        let paths = shadow_geometry(shadow, outline, &[], stroke, bounds);
        if color.alpha() == 0.0
            || !paths
                .iter()
                .any(|part| (part.fill && decoded.is_some()) || part.stroke.is_some())
        {
            return Ok(());
        }
        let placed = placed_shadow(shadow, transform, self.scale);
        let Some(placed_bounds) = shadow_bounds(&paths, placed) else {
            return Ok(());
        };
        let reach = shadow_reach(&paths, shadow, self.scale);
        self.paint_shadow_layer(
            placed_bounds,
            reach,
            shadow,
            color,
            placed,
            clip,
            |scratch, local| {
                for part in &paths {
                    if part.fill
                        && let Some((source, fit)) = &decoded
                    {
                        let mask = if bounded || !shadow.paths.is_empty() {
                            let mut mask = Mask::new(scratch.width(), scratch.height())
                                .ok_or("invalid shadow mask size".to_string())?;
                            if let Some((path, placed)) =
                                exav_office_base::ooxml_raster::fill_geometry(&part.path, local)
                            {
                                mask.fill_path(&path, FillRule::Winding, true, placed);
                            }
                            Some(mask)
                        } else {
                            None
                        };
                        scratch.draw_pixmap(
                            0,
                            0,
                            (**source).as_ref(),
                            &PixmapPaint {
                                quality: FilterQuality::Bicubic,
                                ..PixmapPaint::default()
                            },
                            local.pre_concat(*fit),
                            mask.as_ref(),
                        );
                    }
                    if let Some(stroke) = part.stroke {
                        let pattern = stroke_dash_pattern(stroke).unwrap_or_default();
                        if let Some((paint, skia_stroke)) = stroke_paint(stroke, bounds)? {
                            stroke_visible_path(
                                scratch,
                                &part.path,
                                &paint,
                                &skia_stroke,
                                &pattern,
                                local,
                                None,
                            )?;
                            paint_line_ends(
                                scratch,
                                part.commands,
                                stroke,
                                bounds,
                                false,
                                local,
                                None,
                            )?;
                        }
                    }
                }
                Ok(())
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_placeholder(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        label: Option<&str>,
        transform: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let Ok(rect) = frame_rect(x, y, w, h) else {
            return Ok(());
        };
        let mut paint = Paint::default();
        paint.set_color(parse_color(PLACEHOLDER_STROKE)?);
        paint.anti_alias = true;
        let stroke = Stroke {
            width: 1.0,
            dash: StrokeDash::new(vec![5.0, 4.0], 0.0),
            ..Stroke::default()
        };
        self.pixmap.stroke_path(
            &PathBuilder::from_rect(rect),
            &paint,
            &stroke,
            transform,
            clip,
        );

        let (Some(label), Some(font)) = (label, self.resources.label_font) else {
            return Ok(());
        };
        font::paint_centered_label(
            self.pixmap,
            self.resources.fonts,
            self.glyphs,
            font,
            label,
            PLACEHOLDER_LABEL_PX,
            parse_color(PLACEHOLDER_LABEL)?,
            rect,
            transform,
            clip,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_shadow(
        &mut self,
        x: f32,
        y: f32,
        w: f32,
        h: f32,
        path: &Path,
        commands: &[GeometryPathCommand],
        fill: Option<&SlidePaint>,
        stroke: Option<&SlideStroke>,
        shadow: &SlideShadow,
        is_connector: bool,
        transform: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let color = parse_color(&shadow.color)?;
        let paths = shadow_geometry(shadow, path, commands, stroke, [x, y, w, h]);
        if color.alpha() == 0.0
            || !paths
                .iter()
                .any(|part| (part.fill && fill.is_some()) || part.stroke.is_some())
        {
            return Ok(());
        }
        let placed = placed_shadow(shadow, transform, self.scale);
        let Some(bounds) = shadow_bounds(&paths, placed) else {
            return Ok(());
        };
        let reach = shadow_reach(&paths, shadow, self.scale);
        self.paint_shadow_layer(
            bounds,
            reach,
            shadow,
            color,
            placed,
            clip,
            |scratch, local| {
                for part in &paths {
                    if part.fill
                        && let Some(fill) = fill
                    {
                        let paint = shader_paint(fill, x, y, w, h)?;
                        exav_office_base::ooxml_raster::fill_path(
                            &mut scratch.as_mut(),
                            &part.path,
                            &paint,
                            FillRule::Winding,
                            local,
                            None,
                        );
                    }
                    if let Some(stroke) = part.stroke
                        && let Some((paint, skia_stroke)) = stroke_paint(stroke, [x, y, w, h])?
                    {
                        let pattern = stroke_dash_pattern(stroke).unwrap_or_default();
                        stroke_visible_path(
                            scratch,
                            &part.path,
                            &paint,
                            &skia_stroke,
                            &pattern,
                            local,
                            None,
                        )?;
                        paint_line_ends(
                            scratch,
                            part.commands,
                            stroke,
                            [x, y, w, h],
                            is_connector,
                            local,
                            None,
                        )?;
                    }
                }
                Ok(())
            },
        )
    }

    /// Blurs and tints whatever `draw` lays into a scratch surface, then composites it.
    /// `draw` receives the transform that places the source in that surface.
    #[allow(clippy::too_many_arguments)]
    fn paint_shadow_layer(
        &mut self,
        bounds: Rect,
        reach: f32,
        shadow: &SlideShadow,
        color: Color,
        placed: Transform,
        clip: Option<&Mask>,
        draw: impl FnOnce(&mut Pixmap, Transform) -> Result<(), String>,
    ) -> Result<(), String> {
        let radius = blur::box_radius(shadow.blur * self.scale / 2.0);
        let margin = blur::spread(radius) as f32 + 1.0;
        let surface_width = self.pixmap.width() as f32;
        let surface_height = self.pixmap.height() as f32;
        let left = (bounds.left() - margin - reach).floor().max(-margin);
        let top = (bounds.top() - margin - reach).floor().max(-margin);
        let right = (bounds.right() + margin + reach)
            .ceil()
            .min(surface_width + margin);
        let bottom = (bounds.bottom() + margin + reach)
            .ceil()
            .min(surface_height + margin);
        if right <= left || bottom <= top {
            return Ok(());
        }
        let (scratch_w, scratch_h) = ((right - left) as u32, (bottom - top) as u32);
        let pixels = u64::from(scratch_w) * u64::from(scratch_h);
        if pixels > self.max_shadow_pixels - self.shadow_pixels {
            return Ok(());
        }
        self.shadow_pixels += pixels;
        let Some(mut scratch) = Pixmap::new(scratch_w, scratch_h) else {
            return Ok(());
        };
        draw(
            &mut scratch,
            Transform::from_translate(-left, -top).pre_concat(placed),
        )?;
        for pixel in scratch.pixels_mut() {
            let alpha = (f32::from(pixel.alpha()) * color.alpha()).round() as u8;
            *pixel = ColorU8::from_rgba(
                (color.red() * 255.0).round() as u8,
                (color.green() * 255.0).round() as u8,
                (color.blue() * 255.0).round() as u8,
                alpha,
            )
            .premultiply();
        }
        blur::blur(&mut scratch, radius);
        self.pixmap.draw_pixmap(
            left as i32,
            top as i32,
            scratch.as_ref(),
            &PixmapPaint::default(),
            Transform::identity(),
            clip,
        );
        Ok(())
    }

    fn stroke_path(
        &mut self,
        path: &Path,
        stroke: &SlideStroke,
        bounds: [f32; 4],
        transform: Transform,
        clip: Option<&Mask>,
    ) -> Result<(), String> {
        let pattern = stroke_dash_pattern(stroke).unwrap_or_default();
        let Some(paint) = stroke_paint(stroke, bounds)? else {
            return Ok(());
        };
        let (paint, stroke) = paint;
        stroke_visible_path(
            self.pixmap,
            path,
            &paint,
            &stroke,
            &pattern,
            transform,
            clip,
        )
    }

    fn decode(
        &mut self,
        asset_id: &str,
        effects: &[crate::pptx_render::ImageEffect],
    ) -> Option<DecodedImage> {
        let bytes = self.resources.images.get(asset_id)?;
        let source = match self.asset_hashes.get(asset_id) {
            Some(source) => *source,
            None => {
                let source = source_hash(asset_id, bytes);
                self.asset_hashes.insert(asset_id.to_owned(), source);
                source
            }
        };
        let key = (source, effects_fingerprint(effects));
        if self.refused.contains(&key) {
            return None;
        }
        let image = self.images.decode_with_fonts(
            key,
            bytes,
            effects,
            &mut self.image_budget,
            Some(self.resources.fonts),
        );
        if image.is_none() {
            self.refused.insert(key);
        }
        image
    }
}

/// Pixels a tiled fill may materialise; a larger frame is filled at a coarser
/// resolution rather than refused.
const MAX_TILED_PIXELS: f32 = 8_388_608.0;

/// `a:tile` over a `w`-by-`h` frame, cropped by `a:srcRect` first, as one
/// surface the stretched-picture path can draw, clip and shadow unchanged. The
/// tile repeats at the source's `intrinsic` size, whatever it was rasterised at.
fn tiled_fill(
    source: &Pixmap,
    intrinsic: (f32, f32),
    crop: ImageCrop,
    tile: ImageTile,
    w: f32,
    h: f32,
    scale: f32,
) -> Option<Pixmap> {
    let usable = |value: f32| value.is_finite() && value > 0.0;
    if !(usable(tile.scale_x)
        && usable(tile.scale_y)
        && usable(intrinsic.0)
        && usable(intrinsic.1)
        && usable(w)
        && usable(h)
        && usable(scale))
    {
        return None;
    }
    let fraction = |value: f32| {
        if value.is_finite() {
            value.clamp(0.0, 1.0)
        } else {
            0.0
        }
    };
    let (source_w, source_h) = (source.width() as f32, source.height() as f32);
    let left = (fraction(crop.left) * source_w).round();
    let top = (fraction(crop.top) * source_h).round();
    let right = source_w - (fraction(crop.right) * source_w).round();
    let bottom = source_h - (fraction(crop.bottom) * source_h).round();
    let cropped = if crop.is_whole() {
        None
    } else {
        let rect = IntRect::from_ltrb(left as i32, top as i32, right as i32, bottom as i32)?;
        Some(source.clone_rect(rect)?)
    };
    let tile_source = cropped.as_ref().unwrap_or(source);
    let resolution = scale.min((MAX_TILED_PIXELS / (w * h)).sqrt());
    let width = (w * resolution).ceil().max(1.0);
    let height = (h * resolution)
        .ceil()
        .clamp(1.0, (MAX_TILED_PIXELS / width).max(1.0).floor());
    let width = width.min(MAX_TILED_PIXELS);
    let mut surface = Pixmap::new(width as u32, height as u32)?;
    let shader = Pattern::new(
        tile_source.as_ref(),
        SpreadMode::Repeat,
        FilterQuality::Bicubic,
        1.0,
        Transform::from_scale(
            tile.scale_x * resolution * intrinsic.0 / source_w,
            tile.scale_y * resolution * intrinsic.1 / source_h,
        ),
    );
    surface.fill_rect(
        Rect::from_xywh(0.0, 0.0, width, height)?,
        &Paint {
            shader,
            ..Paint::default()
        },
        Transform::identity(),
        None,
    );
    Some(surface)
}

/// Where a shadow's copy of the source lands: scaled about the surface origin,
/// then offset. `algn` is already folded into `dx`/`dy`.
fn placed_shadow(shadow: &SlideShadow, transform: Transform, scale: f32) -> Transform {
    Transform::from_translate(shadow.dx * scale, shadow.dy * scale)
        .pre_concat(Transform::from_scale(shadow.scale_x, shadow.scale_y))
        .pre_concat(transform)
}

/// The rotate-and-flip a primitive applies about its own centre, matching
/// `applyTransform` in the canvas backend.
fn local_transform(primitive: &Primitive) -> Transform {
    let (x, y, w, h, transform) = match primitive {
        Primitive::Shape {
            x,
            y,
            w,
            h,
            transform,
            ..
        }
        | Primitive::Image {
            x,
            y,
            w,
            h,
            transform,
            ..
        }
        | Primitive::TextBox {
            x,
            y,
            w,
            h,
            transform,
            ..
        }
        | Primitive::Placeholder {
            x,
            y,
            w,
            h,
            transform,
            ..
        }
        | Primitive::Chart {
            x,
            y,
            w,
            h,
            transform,
            ..
        }
        | Primitive::Table {
            x,
            y,
            w,
            h,
            transform,
            ..
        } => (*x, *y, *w, *h, transform),
    };
    if transform.is_identity() {
        return Transform::identity();
    }
    let SlideTransform {
        rotation_deg,
        flip_h,
        flip_v,
    } = *transform;
    let center_x = x + w / 2.0;
    let center_y = y + h / 2.0;
    Transform::from_translate(center_x, center_y)
        .pre_concat(Transform::from_rotate(rotation_deg))
        .pre_concat(Transform::from_scale(
            if flip_h { -1.0 } else { 1.0 },
            if flip_v { -1.0 } else { 1.0 },
        ))
        .pre_concat(Transform::from_translate(-center_x, -center_y))
}

fn frame_rect(x: f32, y: f32, w: f32, h: f32) -> Result<Rect, String> {
    Rect::from_xywh(x, y, w, h).ok_or_else(|| format!("invalid rectangle {x},{y} {w}x{h}"))
}

/// Geometry commands are fractions of the primitive's box, so each coordinate
/// scales by the box before it is placed — the same mapping `buildPath` does in
/// the canvas backend.
fn geometry_path(commands: &[GeometryPathCommand], x: f32, y: f32, w: f32, h: f32) -> Option<Path> {
    exav_office_base::ooxml_raster::path_from_commands(commands, |px, py| (x + px as f32 * w, y + py as f32 * h))
}

fn shader_paint(
    paint: &SlidePaint,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) -> Result<Paint<'static>, String> {
    match paint {
        SlidePaint::Solid { color } => {
            let mut solid = Paint::default();
            solid.set_color(parse_color(color)?);
            solid.anti_alias = true;
            Ok(solid)
        }
        SlidePaint::Gradient {
            gradient_type,
            angle_deg,
            stops,
        } => gradient_paint(*gradient_type, *angle_deg, stops, x, y, w, h),
    }
}

/// Gradient geometry matches the canvas backend: both kinds reach the corner of
/// the box, so raster and browser place the same stops.
fn gradient_paint(
    gradient_type: GradientType,
    angle_deg: Option<f32>,
    stops: &[crate::pptx_render::GradientStop],
    x: f32,
    y: f32,
    w: f32,
    h: f32,
) -> Result<Paint<'static>, String> {
    let mut colors = Vec::with_capacity(stops.len());
    for stop in stops {
        colors.push((stop.position.clamp(0.0, 1.0), parse_color(&stop.color)?));
    }
    colors.sort_by(|left, right| {
        left.0
            .partial_cmp(&right.0)
            .unwrap_or_else(|| left.0.total_cmp(&right.0))
    });
    let Some((_, first)) = colors.first().copied() else {
        return Err("gradient has no stops".to_string());
    };
    if colors.len() == 1 {
        let mut solid = Paint::default();
        solid.set_color(first);
        solid.anti_alias = true;
        return Ok(solid);
    }
    let converted = colors
        .into_iter()
        .map(|(position, color)| GradientStop::new(position, color))
        .collect::<Vec<_>>();

    let center_x = x + w / 2.0;
    let center_y = y + h / 2.0;
    let radius = w.hypot(h) / 2.0;
    let shader = match gradient_type {
        GradientType::Linear => {
            let radians = angle_deg.unwrap_or(0.0).to_radians();
            LinearGradient::new(
                Point::from_xy(
                    center_x - radians.cos() * radius,
                    center_y - radians.sin() * radius,
                ),
                Point::from_xy(
                    center_x + radians.cos() * radius,
                    center_y + radians.sin() * radius,
                ),
                converted,
                SpreadMode::Pad,
                Transform::identity(),
            )
        }
        GradientType::Radial | GradientType::Rectangular | GradientType::Path => {
            let center = Point::from_xy(center_x, center_y);
            RadialGradient::new(
                center,
                0.0,
                center,
                radius,
                converted,
                SpreadMode::Pad,
                Transform::identity(),
            )
        }
    }
    .ok_or_else(|| "invalid gradient".to_string())?;
    Ok(Paint {
        shader,
        anti_alias: true,
        ..Paint::default()
    })
}

fn stroke_visible_path(
    target: &mut Pixmap,
    path: &Path,
    paint: &Paint<'_>,
    stroke: &Stroke,
    pattern: &[f32],
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    if stroke.dash.is_some() && !pattern.is_empty() {
        const MAX_DASH_SEGMENTS: f64 = 1_000_000.0;
        let period = f64::from(pattern.iter().sum::<f32>());
        let cost = |path: &Path| (f64::from(stroke_path_length(path)) / period).ceil();
        let fragments = clip_dashed_polyline(
            path,
            stroke,
            transform,
            (target.width(), target.height()),
            period,
        );
        let segments = match &fragments {
            Some(fragments) => fragments.iter().map(|(path, _)| cost(path)).sum(),
            None => cost(path),
        };
        if !segments.is_finite() || segments > MAX_DASH_SEGMENTS {
            return Err("dashed stroke exceeds raster path budget".to_owned());
        }
        if let Some(fragments) = fragments {
            if let Some(outline) = clipped_dash_outline(fragments, pattern, stroke, transform) {
                target.fill_path(&outline, paint, FillRule::Winding, transform, clip);
            }
            return Ok(());
        }
    }
    exav_office_base::ooxml_raster::stroke_path(&mut target.as_mut(), path, paint, stroke, transform, clip);
    Ok(())
}

/// ECMA-376 preset dash lengths, mirrored in the canvas backend.
fn stroke_dash_pattern(stroke: &SlideStroke) -> Option<Vec<f32>> {
    let w = stroke.width;
    let units: &[f32] = match stroke.dash_style.as_deref() {
        Some("solid") => return None,
        Some("sysDot") => &[1.0, 1.0],
        Some("dot") => &[1.0, 3.0],
        Some("sysDash") => &[3.0, 1.0],
        Some("dash") => &[4.0, 3.0],
        Some("lgDash") => &[8.0, 3.0],
        Some("sysDashDot") => &[3.0, 1.0, 1.0, 1.0],
        Some("dashDot") => &[4.0, 3.0, 1.0, 3.0],
        Some("lgDashDot") => &[8.0, 3.0, 1.0, 3.0],
        Some("dashDotDot" | "sysDashDotDot") => &[3.0, 1.0, 1.0, 1.0, 1.0, 1.0],
        Some("lgDashDotDot") => &[8.0, 3.0, 1.0, 3.0, 1.0, 3.0],
        _ if stroke.dashed => return Some(vec![3.0_f32.max(w * 2.0), 2.0_f32.max(w)]),
        _ => return None,
    };
    Some(units.iter().map(|unit| (unit * w).max(1.0)).collect())
}

fn stroke_dash(stroke: &SlideStroke) -> Option<StrokeDash> {
    stroke_dash_pattern(stroke).and_then(|pattern| StrokeDash::new(pattern, 0.0))
}

fn stroke_paint_shader(
    stroke: &SlideStroke,
    [x, y, w, h]: [f32; 4],
) -> Result<Paint<'static>, String> {
    if let Some(paint) = &stroke.paint {
        shader_paint(paint, x, y, w, h)
    } else {
        let mut paint = Paint::default();
        paint.set_color(parse_color(&stroke.color)?);
        paint.anti_alias = true;
        Ok(paint)
    }
}

fn stroke_paint(
    stroke: &SlideStroke,
    bounds: [f32; 4],
) -> Result<Option<(Paint<'static>, Stroke)>, String> {
    if !stroke.width.is_finite() || stroke.width <= 0.0 {
        return Ok(None);
    }
    let paint = stroke_paint_shader(stroke, bounds)?;
    Ok(Some((
        paint,
        Stroke {
            width: stroke.width,
            dash: stroke_dash(stroke),
            line_join: match stroke.join.as_deref() {
                Some("round") => exav_office_base::shim::tiny_skia::LineJoin::Round,
                Some("bevel") => exav_office_base::shim::tiny_skia::LineJoin::Bevel,
                _ => exav_office_base::shim::tiny_skia::LineJoin::Miter,
            },
            ..Stroke::default()
        },
    )))
}

fn path_points(commands: &[GeometryPathCommand], [x, y, w, h]: [f32; 4]) -> Vec<(f32, f32)> {
    let mut points: Vec<(f32, f32)> = Vec::new();
    let mut push = |px: f32, py: f32| {
        if points.last().is_none_or(|&(lx, ly)| lx != px || ly != py) {
            points.push((px, py));
        }
    };
    for command in commands {
        match *command {
            GeometryPathCommand::Close => continue,
            GeometryPathCommand::Move { x: cx, y: cy }
            | GeometryPathCommand::Line { x: cx, y: cy } => {
                push(x + cx as f32 * w, y + cy as f32 * h);
            }
            GeometryPathCommand::Quad {
                cpx,
                cpy,
                x: cx,
                y: cy,
            } => {
                push(x + cpx as f32 * w, y + cpy as f32 * h);
                push(x + cx as f32 * w, y + cy as f32 * h);
            }
            GeometryPathCommand::Cubic {
                cp1x,
                cp1y,
                cp2x,
                cp2y,
                x: cx,
                y: cy,
            } => {
                push(x + cp1x as f32 * w, y + cp1y as f32 * h);
                push(x + cp2x as f32 * w, y + cp2y as f32 * h);
                push(x + cx as f32 * w, y + cy as f32 * h);
            }
        }
    }
    points
}

/// Mirrors `paintLineEnds` in the canvas backend.
fn paint_line_ends(
    pixmap: &mut Pixmap,
    commands: &[GeometryPathCommand],
    stroke: &SlideStroke,
    bounds: [f32; 4],
    is_connector: bool,
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    if (stroke.head_end.is_none() && stroke.tail_end.is_none())
        || !stroke.width.is_finite()
        || stroke.width <= 0.0
    {
        return Ok(());
    }
    let points = path_points(commands, bounds);
    if points.len() < 2 {
        return Ok(());
    }
    let paint = stroke_paint_shader(stroke, bounds)?;
    let shape_space_oval = is_connector && !matches!(paint.shader, Shader::SolidColor(_));
    let ends = [
        (stroke.head_end.as_ref(), points[1], points[0]),
        (
            stroke.tail_end.as_ref(),
            points[points.len() - 2],
            points[points.len() - 1],
        ),
    ];
    for (end, from, tip) in ends {
        let Some(end) = end else { continue };
        if !end.width.is_finite()
            || !end.length.is_finite()
            || end.width <= 0.0
            || end.length <= 0.0
        {
            continue;
        }
        let dx = tip.0 - from.0;
        let dy = tip.1 - from.1;
        let distance = dx.hypot(dy);
        if !distance.is_finite() || distance < 1e-6 {
            continue;
        }
        paint_line_end(
            pixmap,
            end,
            tip,
            dx / distance,
            dy / distance,
            stroke.width,
            &paint,
            shape_space_oval,
            transform,
            clip,
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn paint_line_end(
    pixmap: &mut Pixmap,
    end: &StrokeEnd,
    (tx, ty): (f32, f32),
    ux: f32,
    uy: f32,
    stroke_width: f32,
    paint: &Paint<'static>,
    shape_space_oval: bool,
    transform: Transform,
    clip: Option<&Mask>,
) {
    let (mut target, rule) = (pixmap.as_mut(), FillRule::Winding);
    let half = end.width / 2.0;
    let (nx, ny) = (-uy * half, ux * half);
    let (bx, by) = (tx - ux * end.length, ty - uy * end.length);
    match end.kind.as_str() {
        "triangle" => {
            let mut builder = PathBuilder::new();
            builder.move_to(tx, ty);
            builder.line_to(bx + nx, by + ny);
            builder.line_to(bx - nx, by - ny);
            builder.close();
            if let Some(path) = builder.finish() {
                exav_office_base::ooxml_raster::fill_path(&mut target, &path, paint, rule, transform, clip);
            }
        }
        "stealth" => {
            let mut builder = PathBuilder::new();
            builder.move_to(tx, ty);
            builder.line_to(bx + nx, by + ny);
            // The notch is two thirds of the length from the tip, as measured.
            let notch = end.length * 2.0 / 3.0;
            builder.line_to(tx - ux * notch, ty - uy * notch);
            builder.line_to(bx - nx, by - ny);
            builder.close();
            if let Some(path) = builder.finish() {
                exav_office_base::ooxml_raster::fill_path(&mut target, &path, paint, rule, transform, clip);
            }
        }
        "arrow" => {
            let mut builder = PathBuilder::new();
            builder.move_to(bx + nx, by + ny);
            builder.line_to(tx, ty);
            builder.line_to(bx - nx, by - ny);
            if let Some(path) = builder.finish() {
                let open = Stroke {
                    width: stroke_width,
                    line_join: exav_office_base::shim::tiny_skia::LineJoin::Miter,
                    ..Stroke::default()
                };
                exav_office_base::ooxml_raster::stroke_path(&mut target, &path, paint, &open, transform, clip);
            }
        }
        "diamond" => {
            let (ax, ay) = (ux * end.length / 2.0, uy * end.length / 2.0);
            let mut builder = PathBuilder::new();
            builder.move_to(tx + ax, ty + ay);
            builder.line_to(tx + nx, ty + ny);
            builder.line_to(tx - ax, ty - ay);
            builder.line_to(tx - nx, ty - ny);
            builder.close();
            if let Some(path) = builder.finish() {
                exav_office_base::ooxml_raster::fill_path(&mut target, &path, paint, rule, transform, clip);
            }
        }
        "oval" => {
            let rx = end.length / 2.0;
            if let Some(circle) = PathBuilder::from_circle(0.0, 0.0, 1.0) {
                let ellipse_base = if shape_space_oval {
                    Transform::identity()
                } else {
                    transform
                };
                let ellipse_transform = ellipse_base
                    .pre_concat(Transform::from_translate(tx, ty))
                    .pre_concat(Transform::from_rotate(uy.atan2(ux).to_degrees()))
                    .pre_concat(Transform::from_scale(rx, half));
                if shape_space_oval {
                    if let Some(ellipse) = circle.transform(ellipse_transform) {
                        exav_office_base::ooxml_raster::fill_path(
                            &mut target,
                            &ellipse,
                            paint,
                            rule,
                            transform,
                            clip,
                        );
                    }
                } else {
                    exav_office_base::ooxml_raster::fill_path(
                        &mut target,
                        &circle,
                        paint,
                        rule,
                        ellipse_transform,
                        clip,
                    );
                }
            }
        }
        _ => {}
    }
}

/// Decoded assets shared across the slides of one render job, keyed by asset
/// identity and effects; each entry paints once rather than once per reference.
pub struct ImageCache {
    decoded: HashMap<ImageKey, DecodedImage>,
    order: VecDeque<ImageKey>,
    retained: u64,
    cap: u64,
    metafiles: crate::pptx_edit::MetafileSvgCache,
    fontdb: Option<(u64, usize, Arc<svg::usvg::fontdb::Database>)>,
}

type ImageKey = (u64, u64);

/// A decoded picture and the size in CSS px its pixels span: a raster's own
/// pixel size, or an SVG's intrinsic size however far it was supersampled.
#[derive(Clone)]
struct DecodedImage {
    pixmap: Arc<Pixmap>,
    intrinsic: (f32, f32),
}

impl Default for ImageCache {
    fn default() -> Self {
        Self {
            decoded: HashMap::new(),
            order: VecDeque::new(),
            retained: 0,
            cap: MAX_CACHED_IMAGE_BYTES,
            metafiles: Default::default(),
            fontdb: None,
        }
    }
}

impl ImageCache {
    fn decode_with_fonts(
        &mut self,
        key: ImageKey,
        bytes: &[u8],
        effects: &[crate::pptx_render::ImageEffect],
        budget: &mut ImageBudget,
        fonts: Option<&FontStore>,
    ) -> Option<DecodedImage> {
        let metafile = exav_office_base::ooxml_metafile::is_metafile(bytes);
        let source = key.0;
        let key = if metafile {
            metafile_key(key, fonts)
        } else {
            key
        };
        if let Some(image) = self.decoded.get(&key) {
            return Some(image.clone());
        }
        let svg = if metafile {
            Some(self.metafiles.resolve(&source.to_string(), bytes)?)
        } else {
            None
        };
        let image = if let Some(svg) = svg {
            let left = (MAX_SLIDE_IMAGE_PIXELS.saturating_sub(budget.pixels))
                .min(MAX_SLIDE_IMAGE_BYTES.saturating_sub(budget.bytes) / 8)
                .min(MAX_IMAGE_PIXELS);
            let fontdb = if svg::has_text_element(&svg) {
                fonts.map(|fonts| self.fontdb_for(fonts))
            } else {
                None
            };
            let work_left = MAX_SLIDE_SVG_WORK.saturating_sub(budget.work);
            let image = svg::parse_metafile_within(&svg, left, work_left, fontdb).ok()?;
            budget.charge(image.pixels(), image.pixels().saturating_mul(8))?;
            budget.work += image.work();
            let intrinsic = image.intrinsic();
            let (data, size) = image.render().ok()?;
            decoded_image(data, size, intrinsic, effects)?
        } else {
            budget.decode(bytes, effects)?
        };
        self.remember(key, image.clone());
        Some(image)
    }

    fn fontdb_for(&mut self, fonts: &FontStore) -> Arc<svg::usvg::fontdb::Database> {
        let generation = (fonts.id(), fonts.font_count());
        if let Some((id, count, fontdb)) = &self.fontdb
            && (*id, *count) == generation
        {
            return Arc::clone(fontdb);
        }
        let fontdb = svg::metafile_fontdb(fonts);
        self.fontdb = Some((generation.0, generation.1, Arc::clone(&fontdb)));
        fontdb
    }

    /// Keeps a decode while the cache has room; oldest insertions evict first.
    fn remember(&mut self, key: ImageKey, image: DecodedImage) {
        let cost = image.pixmap.data().len() as u64;
        while self.retained + cost > self.cap {
            let Some(oldest) = self.order.pop_front() else {
                return;
            };
            if let Some(evicted) = self.decoded.remove(&oldest) {
                self.retained -= evicted.pixmap.data().len() as u64;
            }
        }
        self.retained += cost;
        self.order.push_back(key);
        self.decoded.insert(key, image);
    }
}

fn font_generation(fonts: Option<&FontStore>) -> (u64, usize) {
    fonts.map_or((0, 0), |fonts| (fonts.id(), fonts.font_count()))
}

fn metafile_key(key: ImageKey, fonts: Option<&FontStore>) -> ImageKey {
    let (id, count) = font_generation(fonts);
    let mut hasher = DefaultHasher::new();
    key.0.hash(&mut hasher);
    id.hash(&mut hasher);
    count.hash(&mut hasher);
    (hasher.finish(), key.1)
}

/// An asset id plus its encoded bytes identify a decode: an id that starts
/// resolving to new content gets a new entry.
fn source_hash(asset_id: &str, bytes: &[u8]) -> u64 {
    let mut hasher = DefaultHasher::new();
    asset_id.hash(&mut hasher);
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn effects_fingerprint(effects: &[crate::pptx_render::ImageEffect]) -> u64 {
    let mut hasher = DefaultHasher::new();
    for effect in effects {
        std::mem::discriminant(effect).hash(&mut hasher);
        match effect {
            crate::pptx_render::ImageEffect::BiLevel { threshold } => {
                threshold.to_bits().hash(&mut hasher);
            }
            crate::pptx_render::ImageEffect::Grayscale => {}
            crate::pptx_render::ImageEffect::Alpha { amount } => {
                amount.to_bits().hash(&mut hasher);
            }
            crate::pptx_render::ImageEffect::Luminance {
                brightness,
                contrast,
            } => {
                brightness.to_bits().hash(&mut hasher);
                contrast.to_bits().hash(&mut hasher);
            }
            crate::pptx_render::ImageEffect::Duotone { shadow, highlight } => {
                shadow.hash(&mut hasher);
                highlight.hash(&mut hasher);
            }
            crate::pptx_render::ImageEffect::ColorChange {
                from,
                to,
                use_alpha,
            } => {
                from.hash(&mut hasher);
                to.hash(&mut hasher);
                use_alpha.hash(&mut hasher);
            }
        }
    }
    hasher.finish()
}

/// One slide's decode budget: what its fresh decodes may still cost.
#[derive(Default)]
struct ImageBudget {
    pixels: u64,
    bytes: u64,
    work: u64,
}

/// Decoder limits holding one image to what the slide may still spend on
/// it, so a frame larger than the declared size fails against the budget
/// left instead of the default limit.
fn decoder_limits(
    declared_width: u32,
    declared_height: u32,
    cost: u64,
    spent_bytes: u64,
) -> exav_office_base::shim::image::Limits {
    let mut limits = exav_office_base::shim::image::Limits::default();
    limits.max_image_width = Some(declared_width);
    limits.max_image_height = Some(declared_height);
    limits.max_alloc = Some(
        MAX_IMAGE_BYTES
            .saturating_sub(cost)
            .min(MAX_SLIDE_IMAGE_BYTES.saturating_sub(spent_bytes)),
    );
    limits
}

impl ImageBudget {
    /// Decoded pixels, or `None` for content this backend will not draw: bytes
    /// it cannot decode, an image past [`MAX_IMAGE_PIXELS`], or one the slide
    /// has no budget left for.
    fn decode(
        &mut self,
        bytes: &[u8],
        effects: &[crate::pptx_render::ImageEffect],
    ) -> Option<DecodedImage> {
        let (data, size, intrinsic) = if svg::looks_like_svg(bytes) {
            self.rasterize_svg(bytes)?
        } else {
            let (data, size) = self.decode_raster(bytes)?;
            (data, size, (size.width() as f32, size.height() as f32))
        };
        decoded_image(data, size, intrinsic, effects)
    }

    /// Straight-alpha RGBA from any format `image` identifies.
    fn decode_raster(&mut self, bytes: &[u8]) -> Option<(Vec<u8>, IntSize)> {
        use exav_office_base::shim::image::ImageDecoder as _;

        let bytes = exav_office_base::ooxml_raster::png_with_end(bytes);
        let reader = exav_office_base::shim::image::ImageReader::new(Cursor::new(bytes.as_ref()))
            .with_guessed_format()
            .ok()?;
        let tiff = reader.format() == Some(exav_office_base::shim::image::ImageFormat::Tiff);
        if tiff && exav_office_base::ooxml_drawingml::media::tiff_bounded_pixels(&bytes).is_none() {
            return None;
        }
        let mut decoder = match reader.into_decoder() {
            Ok(decoder) => decoder,
            Err(_) if tiff => return self.transcode_tiff(&bytes),
            Err(_) => return None,
        };
        let (declared_width, declared_height) = decoder.dimensions();
        let declared = u64::from(declared_width) * u64::from(declared_height);
        if declared > MAX_IMAGE_PIXELS {
            return self.decode_reduced(&bytes, declared_width, declared_height);
        }
        let cost = decoder
            .total_bytes()
            .saturating_add(declared.saturating_mul(4));
        self.charge(declared, cost)?;
        decoder
            .set_limits(decoder_limits(
                declared_width,
                declared_height,
                cost,
                self.bytes,
            ))
            .ok()?;
        let orientation = decoder.orientation().ok()?;
        let mut decoded = exav_office_base::shim::image::DynamicImage::from_decoder(decoder).ok()?;
        decoded.apply_orientation(orientation);
        let size = IntSize::from_wh(decoded.width(), decoded.height())?;
        Some((decoded.into_rgba8().into_raw(), size))
    }

    /// A TIFF `image` cannot open, such as CMYK with alpha, through the decoder
    /// the canvas engine uses. The slide is charged before any pixels decode.
    fn transcode_tiff(&mut self, bytes: &[u8]) -> Option<(Vec<u8>, IntSize)> {
        let (pixels, cost) = exav_office_base::ooxml_drawingml::media::tiff_transcode_cost(bytes)?;
        self.charge(pixels, cost)?;
        let png = exav_office_base::ooxml_drawingml::media::decode_tiff_png(bytes).ok()?;
        let rgba = exav_office_base::shim::image::load_from_memory_with_format(&png, exav_office_base::shim::image::ImageFormat::Png)
            .ok()?
            .into_rgba8();
        let size = IntSize::from_wh(rgba.width(), rgba.height())?;
        Some((rgba.into_raw(), size))
    }

    /// A JPEG or PNG past [`MAX_IMAGE_PIXELS`], decoded at a reduced size, or
    /// `None` when no reduction fits. The slide is charged the source pixels the
    /// decode reads and the bytes it may hold, before it allocates.
    fn decode_reduced(
        &mut self,
        bytes: &[u8],
        width: u32,
        height: u32,
    ) -> Option<(Vec<u8>, IntSize)> {
        let (pixels, cost) =
            exav_office_base::ooxml_raster::downscale::reduced_cost(bytes, width, height, MAX_IMAGE_PIXELS)?;
        if self.pixels + pixels > MAX_SLIDE_IMAGE_PIXELS
            || cost > MAX_IMAGE_BYTES
            || self.bytes + cost > MAX_SLIDE_IMAGE_BYTES
        {
            return None;
        }
        self.pixels += pixels;
        self.bytes += cost;
        let (data, width, height) =
            exav_office_base::ooxml_raster::downscale::decode_reduced(bytes, MAX_IMAGE_PIXELS)?;
        Some((data, IntSize::from_wh(width, height)?))
    }

    /// The same, from an SVG the sandbox accepts, with its intrinsic size,
    /// supersampled only as far as the budget left allows. The charge covers
    /// the raster and every layer the render stacks on it. A refusal is an
    /// undecodable image like any other, and carries nothing from the document.
    fn rasterize_svg(&mut self, bytes: &[u8]) -> Option<(Vec<u8>, IntSize, (f32, f32))> {
        let left = (MAX_SLIDE_IMAGE_PIXELS.saturating_sub(self.pixels))
            .min(MAX_SLIDE_IMAGE_BYTES.saturating_sub(self.bytes) / 8)
            .min(MAX_IMAGE_PIXELS);
        let work_left = MAX_SLIDE_SVG_WORK.saturating_sub(self.work);
        let image = svg::parse_within_work(bytes, left, work_left).ok()?;
        let pixels = image.pixels();
        self.charge(pixels, pixels.saturating_mul(8))?;
        self.work += image.work();
        let (data, size) = image.render().ok()?;
        Some((data, size, image.intrinsic()))
    }

    /// Charges a decode before it allocates, so a stream that fails late still
    /// costs what it claimed.
    fn charge(&mut self, pixels: u64, bytes: u64) -> Option<()> {
        if pixels > MAX_IMAGE_PIXELS || self.pixels + pixels > MAX_SLIDE_IMAGE_PIXELS {
            return None;
        }
        if bytes > MAX_IMAGE_BYTES || self.bytes + bytes > MAX_SLIDE_IMAGE_BYTES {
            return None;
        }
        self.pixels += pixels;
        self.bytes += bytes;
        Some(())
    }
}

fn decoded_image(
    mut data: Vec<u8>,
    size: IntSize,
    intrinsic: (f32, f32),
    effects: &[crate::pptx_render::ImageEffect],
) -> Option<DecodedImage> {
    crate::pptx_render::apply_image_effects(&mut data, effects);
    exav_office_base::ooxml_raster::premultiply_rgba(&mut data);
    Some(DecodedImage {
        pixmap: Arc::new(Pixmap::from_vec(data, size)?),
        intrinsic,
    })
}

/// Colors arrive resolved to `#rrggbb` by the layout pass; the longer CSS forms
/// are accepted so a hand-built display list reads the same as the canvas one.
pub(crate) fn parse_color(value: &str) -> Result<Color, String> {
    if value.eq_ignore_ascii_case("transparent") {
        return Ok(Color::TRANSPARENT);
    }
    if let Some(hex) = value.strip_prefix('#') {
        return exav_office_base::ooxml_raster::parse_hex_color(hex).ok_or_else(|| format!("bad color: {value}"));
    }
    Err(format!("bad color: {value}"))
}

