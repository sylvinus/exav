// How a tree is drawn (layers for clips, pattern tiles, the filters for
// pictures and patterns) follows resvg 0.48.1 (src/render.rs, src/clip.rs,
// src/path.rs, src/image.rs), Apache-2.0 OR MIT, Copyright 2018 the Resvg
// Authors.

use super::tiny_skia::{
    Color as SkiaColor, FillRule as SkiaRule, FilterQuality, GradientStop as SkiaStop,
    LinearGradient as SkiaGradient, Mask, Paint as SkiaPaint, Pattern as SkiaPattern, Pixmap,
    PixmapMut, PixmapPaint, Point, Rect, Shader, SpreadMode, Transform, leave_out,
};
use super::tree::*;

/// The largest side of a pattern tile or a layer.
const MAX_SIDE: u32 = 8192;

/// Draws `tree`, placed by `transform`, over what `pixmap` holds. A layer or a
/// tile that cannot be made leaves out what needed it.
pub fn render(tree: &Tree, transform: Transform, pixmap: &mut PixmapMut<'_>) {
    let mut tiles = Tiles::default();
    group(tree.root(), transform, pixmap, (0, 0), &mut tiles);
}

/// The tile last made, which the next shape most often repeats.
#[derive(Default)]
struct Tiles {
    held: Option<(usize, u32, u32, Pixmap)>,
}

/// `shift` is where the surface's corner is in the picture being drawn, for
/// layers.
fn group(
    held: &Group,
    transform: Transform,
    pixmap: &mut PixmapMut<'_>,
    shift: (i32, i32),
    tiles: &mut Tiles,
) {
    for node in held.children() {
        let shifted = transform.post_translate(-shift.0 as f32, -shift.1 as f32);
        match node {
            Node::Group(inner) => match inner.clip_path() {
                Some(clip) => clipped(inner, clip, transform, pixmap, shift, tiles),
                None => group(inner, transform, pixmap, shift, tiles),
            },
            Node::Path(path) => shape(path, shifted, pixmap, tiles),
            Node::Image(image) => picture(image, shifted, pixmap),
            Node::Text(text) => group(text.flattened(), transform, pixmap, shift, tiles),
        }
    }
}

/// Draws the group apart, cuts it out with its clip paths, and adds it.
fn clipped(
    held: &Group,
    clip: &ClipPath,
    transform: Transform,
    pixmap: &mut PixmapMut<'_>,
    shift: (i32, i32),
    tiles: &mut Tiles,
) {
    let bounds = transformed(held.abs_layer_bounding_box().to_rect(), transform);
    // Two pixels more on each side, for edges and hairlines, held to the
    // surface.
    let low = |v: f32, at: i32| (v.floor() as i32).saturating_sub(2).max(at);
    let high = |v: f32, at: i32, side: u32| {
        (v.ceil() as i32)
            .saturating_add(2)
            .min(at.saturating_add(side.min(i32::MAX as u32) as i32))
    };
    let (left, top) = (low(bounds.left(), shift.0), low(bounds.top(), shift.1));
    let right = high(bounds.right(), shift.0, pixmap.width());
    let bottom = high(bounds.bottom(), shift.1, pixmap.height());
    if right <= left || bottom <= top {
        return;
    }
    let Some(mut layer) = Pixmap::new(right.abs_diff(left), bottom.abs_diff(top)) else {
        leave_out();
        return;
    };
    group(held, transform, &mut layer.as_mut(), (left, top), tiles);
    let placed = transform.post_translate(-left as f32, -top as f32);
    if !cut(clip, placed, &mut layer) {
        leave_out();
        return;
    }
    pixmap.draw_pixmap(
        left - shift.0,
        top - shift.1,
        layer.as_ref(),
        &PixmapPaint {
            quality: FilterQuality::Nearest,
            ..PixmapPaint::default()
        },
        Transform::identity(),
        None,
    );
}

/// Keeps of `layer` what lies in the clip path and in those that clip it.
/// False when there is no room for the mask: nothing is to be kept.
fn cut(clip: &ClipPath, transform: Transform, layer: &mut Pixmap) -> bool {
    let Some(mut mask) = Mask::new(layer.width(), layer.height()) else {
        return false;
    };
    for node in clip.root().children() {
        if let Node::Path(path) = node {
            let rule = path
                .fill()
                .map_or(SkiaRule::Winding, |f| skia_rule(f.rule()));
            mask.fill_path(
                path.data(),
                rule,
                true,
                transform.pre_concat(path.abs_transform()),
            );
        }
    }
    if let Some(outer) = clip.clip_path()
        && !cut(outer, transform, layer)
    {
        return false;
    }
    for (pixel, &m) in layer
        .data_mut()
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip(mask.data())
    {
        for c in pixel {
            *c = ((u16::from(*c) * u16::from(m) + 255) >> 8) as u8;
        }
    }
    true
}

fn skia_rule(rule: FillRule) -> SkiaRule {
    match rule {
        FillRule::NonZero => SkiaRule::Winding,
        FillRule::EvenOdd => SkiaRule::EvenOdd,
    }
}

fn alpha(opacity: f32) -> u8 {
    (opacity.clamp(0.0, 1.0) * 255.0 + 0.5) as u8
}

fn shape(path: &Path, transform: Transform, pixmap: &mut PixmapMut<'_>, tiles: &mut Tiles) {
    let transform = transform.pre_concat(path.abs_transform());
    let bounds = path.data().bounds();
    // A flat shape has no inside.
    let fill = path
        .fill()
        .filter(|_| bounds.width() > 0.0 && bounds.height() > 0.0);
    if let Some(fill) = fill {
        with_paint(fill.paint(), fill.opacity(), transform, tiles, |paint| {
            pixmap.fill_path(path.data(), paint, skia_rule(fill.rule()), transform, None);
        });
    }
    if let Some(stroke) = path.stroke() {
        let drawn = stroke.to_tiny_skia();
        with_paint(
            stroke.paint(),
            stroke.opacity(),
            transform,
            tiles,
            |paint| {
                pixmap.stroke_path(path.data(), paint, &drawn, transform, None);
            },
        );
    }
}

/// Calls `draw` with the paint, if there is one to make.
fn with_paint(
    paint: &Paint,
    opacity: f32,
    transform: Transform,
    tiles: &mut Tiles,
    draw: impl FnOnce(&SkiaPaint<'_>),
) {
    match paint {
        Paint::Color(c) => {
            let mut made = SkiaPaint::default();
            made.set_color(SkiaColor::from_rgba8(
                c.red,
                c.green,
                c.blue,
                alpha(opacity),
            ));
            draw(&made);
        }
        Paint::LinearGradient(g) => {
            let stops = g
                .stops
                .iter()
                .map(|s| {
                    let color = SkiaColor::from_rgba8(
                        s.color.red,
                        s.color.green,
                        s.color.blue,
                        alpha(s.opacity * opacity),
                    );
                    SkiaStop::new(s.offset, color)
                })
                .collect();
            let made = SkiaGradient::new(
                Point::from_xy(g.from.0, g.from.1),
                Point::from_xy(g.to.0, g.to.1),
                stops,
                g.spread,
                Transform::identity(),
            );
            if let Some(shader) = made {
                draw(&shader_paint(shader));
            }
        }
        Paint::RadialGradient(g) => match **g {},
        Paint::Pattern(pattern) => {
            let (sx, sy) = transform.get_scale();
            let rect = pattern.rect();
            let (w, h) = ((rect.width() * sx).round(), (rect.height() * sy).round());
            let side = MAX_SIDE as f32;
            if !(w >= 1.0 && h >= 1.0 && w <= side && h <= side) {
                leave_out();
                return;
            }
            let key = (
                std::sync::Arc::as_ptr(pattern) as usize,
                sx.to_bits(),
                sy.to_bits(),
            );
            if !matches!(&tiles.held, Some((p, x, y, _)) if (*p, *x, *y) == key) {
                let Some(mut tile) = Pixmap::new(w as u32, h as u32) else {
                    leave_out();
                    return;
                };
                // A tile holds no pattern, so this does not come back here.
                group(
                    pattern.root(),
                    Transform::from_scale(sx, sy),
                    &mut tile.as_mut(),
                    (0, 0),
                    &mut Tiles::default(),
                );
                tiles.held = Some((key.0, key.1, key.2, tile));
            }
            let Some((.., tile)) = &tiles.held else {
                return;
            };
            let place = Transform::from_translate(rect.x(), rect.y()).pre_scale(1.0 / sx, 1.0 / sy);
            let shader = SkiaPattern::new(
                tile.as_ref(),
                SpreadMode::Repeat,
                FilterQuality::Bicubic,
                opacity,
                place,
            );
            draw(&shader_paint(shader));
        }
    }
}

fn shader_paint(shader: Shader<'_>) -> SkiaPaint<'_> {
    SkiaPaint {
        shader,
        ..SkiaPaint::default()
    }
}

fn picture(image: &Image, transform: Transform, pixmap: &mut PixmapMut<'_>) {
    let pixels = image.pixels.as_ref();
    let Some(rect) = Rect::from_xywh(0.0, 0.0, pixels.width() as f32, pixels.height() as f32)
    else {
        return;
    };
    let shader = SkiaPattern::new(
        pixels.as_ref(),
        SpreadMode::Pad,
        FilterQuality::Bicubic,
        image.opacity,
        Transform::identity(),
    );
    pixmap.fill_rect(
        rect,
        &shader_paint(shader),
        transform.pre_concat(image.abs_transform()),
        None,
    );
}
