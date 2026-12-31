// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Glyph rasterization for the pre-shaped runs the display list carries.

use exav_render_ooxml::ooxml_text::{FontId, FontStore, PathCmd, ShapeFeature, ShapedGlyph, shape};
use crate::pptx_render::{PositionedTextLine, PositionedTextRun};
use exav_render_ooxml::shim::tiny_skia::{Color, Mask, Paint, Path, Pixmap, Rect, Transform};

use crate::pptx_raster::{RenderResources, parse_color};

/// Store-bound glyph outlines reusable across slides.
#[derive(Default)]
pub struct GlyphCache {
    inner: exav_render_ooxml::ooxml_raster::GlyphCache,
}

/// Paint one text box's positioned lines. Nothing is shaped here: the layout
/// pass already placed every glyph in slide coordinates.
pub(crate) fn paint_lines(
    pixmap: &mut Pixmap,
    resources: &RenderResources<'_>,
    cache: &mut GlyphCache,
    lines: &[PositionedTextLine],
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    for line in lines {
        for run in &line.runs {
            paint_run(
                pixmap,
                resources,
                cache,
                run,
                line.baseline,
                transform,
                clip,
            )?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn paint_run(
    pixmap: &mut Pixmap,
    resources: &RenderResources<'_>,
    cache: &mut GlyphCache,
    run: &PositionedTextRun,
    baseline: f32,
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    if !run.font_size_px.is_finite() || run.font_size_px <= 0.0 {
        return Err("run font size must be finite and positive".to_string());
    }
    let mut paint = Paint::default();
    paint.set_color(parse_color(&run.color)?);
    paint.anti_alias = true;

    let font = FontId::from_u32(run.font_id);
    let features: &[ShapeFeature] = if run.kerning { &[] } else { &[UNKERNED] };
    let fitted = fitted_pieces(run, baseline - run.baseline_offset_px, |text| {
        shape(resources.fonts, font, text, run.font_size_px, features).ok()
    });
    let laid_out = || {
        run.glyphs.iter().map(|glyph| FittedGlyph {
            glyph_id: glyph.glyph_id,
            x: glyph.x + glyph.x_offset,
            y: glyph.y_offset,
            stretch: 1.0,
        })
    };
    let glyphs: Box<dyn Iterator<Item = FittedGlyph>> = match fitted {
        Some(fitted) => Box::new(fitted.into_iter()),
        None => Box::new(laid_out()),
    };
    for glyph in glyphs {
        if !glyph.x.is_finite() || !glyph.y.is_finite() {
            return Err("glyph position must be finite".to_string());
        }
        paint_glyph(
            pixmap,
            resources.fonts,
            cache,
            font,
            glyph.glyph_id,
            run.font_size_px,
            glyph.x,
            glyph.y,
            &paint,
            transform.pre_concat(Transform::from_row(
                glyph.stretch,
                0.0,
                0.0,
                1.0,
                glyph.x - glyph.x * glyph.stretch,
                0.0,
            )),
            clip,
        )?;
    }

    if run.underline {
        paint_underline(
            pixmap,
            run,
            baseline - run.baseline_offset_px,
            &paint,
            transform,
            clip,
        );
    }
    let strike_y = baseline - run.baseline_offset_px - run.font_size_px * 0.3;
    let thickness = 1.0_f32.max(run.font_size_px * 0.05);
    let offsets: &[f32] = match run.strike.as_deref() {
        Some("sngStrike") => &[0.0],
        Some("dblStrike") => &[-thickness, thickness],
        _ => &[],
    };
    for offset in offsets {
        if let Some(rect) = Rect::from_xywh(run.x, strike_y + offset, run.width, thickness) {
            pixmap.fill_rect(rect, &paint, transform, clip);
        }
    }
    Ok(())
}

/// The feature a run laid out without kerning is measured and painted with, as the canvas sets `fontKerning`.
const UNKERNED: ShapeFeature = ShapeFeature {
    tag: *b"kern",
    value: 0,
};
const FIT_MIN: f64 = 0.75;
const FIT_MAX: f64 = 1.45;

/// Whitespace as the canvas backend's `\s` reads it: ECMAScript white space and line terminators.
fn is_space(ch: char) -> bool {
    matches!(ch as u32,
        0x09..=0x0d | 0x20 | 0xa0 | 0x1680 | 0x2000..=0x200a | 0x2028 | 0x2029 | 0x202f | 0x205f | 0x3000 | 0xfeff)
}

/// How far a cluster may sit from the pen before it departs: 0.0001 px, or two single-precision steps at that x.
fn departure_tolerance(expected: f32) -> f32 {
    0.0001_f32.max(expected.abs() * 2f32.powi(-21))
}

fn is_cjk(ch: char) -> bool {
    matches!(ch as u32,
        0x3000..=0x3098 | 0x309b..=0x30ff | 0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xac00..=0xd7af |
        0xf900..=0xfaff | 0xff00..=0xffef | 0x20000..=0x2ffff)
}

/// A glyph to paint: its id, pen x, baseline y and horizontal stretch about its origin.
#[derive(Debug, Clone, Copy, PartialEq)]
struct FittedGlyph {
    glyph_id: u32,
    x: f32,
    y: f32,
    stretch: f32,
}

/// One piece of a fitted run: its text and glyph ranges, where it starts and where the next one does.
struct Piece {
    text_start: usize,
    text_end: usize,
    glyph_start: usize,
    glyph_end: usize,
    x: f32,
    end_x: f64,
}

/// The pieces of a run laid out on another family's widths, split where a glyph departs from the pen of its own
/// advances, exactly as the canvas backend splits it; `None` for a run that is not fitted. Every decision reads the
/// run's single-precision values, which the canvas backend reads too.
fn pieces(run: &PositionedTextRun) -> Option<(Vec<u16>, Vec<Piece>)> {
    use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};
    let glyphs = &run.glyphs;
    if glyphs.is_empty() || run.letter_spacing_px != 0.0 {
        return None;
    }
    if glyphs
        .windows(2)
        .any(|pair| pair[1].cluster < pair[0].cluster)
    {
        return None;
    }
    let departs = |index: usize| {
        if index > 0 && glyphs[index].cluster == glyphs[index - 1].cluster {
            return false;
        }
        let expected = index.checked_sub(1).map_or(run.x, |previous| {
            glyphs[previous].x + glyphs[previous].advance
        });
        (glyphs[index].x - expected).abs() > departure_tolerance(expected)
    };
    if !(1..glyphs.len()).any(departs) {
        return None;
    }
    let mut lefts: Vec<(u32, f32)> = Vec::new();
    for glyph in glyphs {
        match lefts.last_mut() {
            Some((cluster, left)) if *cluster == glyph.cluster => *left = left.min(glyph.x),
            _ => lefts.push((glyph.cluster, glyph.x)),
        }
    }
    if let Some(&(_, first)) = lefts.first()
        && lefts[1..]
            .iter()
            .find(|(_, left)| (f64::from(*left) - f64::from(first)).abs() > 0.01)
            .is_some_and(|(_, left)| *left < first)
    {
        return None;
    }
    let units: Vec<u16> = run.text.encode_utf16().collect();
    let length = units.len();
    let char_at = |offset: usize| -> Option<char> {
        char::decode_utf16(units.get(offset..)?.iter().copied())
            .next()?
            .ok()
    };
    let char_before = |offset: usize| -> Option<char> {
        let start = if offset >= 2
            && (0xdc00..=0xdfff).contains(&units[offset - 1])
            && (0xd800..=0xdbff).contains(&units[offset - 2])
        {
            offset - 2
        } else {
            offset.checked_sub(1)?
        };
        char_at(start)
    };
    let continuation = |offset: usize| {
        char_at(offset).is_some_and(|ch| {
            ch.general_category_group() == GeneralCategoryGroup::Mark
                || ch == '\u{200c}'
                || ch == '\u{200d}'
        }) || char_before(offset) == Some('\u{200d}')
    };
    let boundary = |offset: usize, departs: bool| {
        char_before(offset).is_some_and(is_space)
            || char_at(offset).is_some_and(is_cjk)
            || char_before(offset).is_some_and(is_cjk)
            || (departs && char_at(offset).is_some_and(is_space))
    };
    let offset = |index: usize| (glyphs[index].cluster.saturating_sub(run.start)) as usize;
    let fitted = (1..glyphs.len()).any(|index| {
        let at = offset(index);
        glyphs[index - 1].advance > 0.0
            && at > 0
            && at < length
            && departs(index)
            && !continuation(at)
            && !boundary(at, true)
    });
    if !fitted {
        return None;
    }
    let mut pieces = Vec::new();
    let mut text_start = 0;
    let mut glyph_start = 0;
    let mut x = run.x;
    for (index, glyph) in glyphs.iter().enumerate() {
        let at = offset(index);
        if at > text_start && at < length && departs(index) {
            pieces.push(Piece {
                text_start,
                text_end: at,
                glyph_start,
                glyph_end: index,
                x,
                end_x: f64::from(glyph.x),
            });
            text_start = at;
            glyph_start = index;
            x = glyph.x;
        }
    }
    pieces.push(Piece {
        text_start,
        text_end: length,
        glyph_start,
        glyph_end: glyphs.len(),
        x,
        end_x: f64::from(run.x) + f64::from(run.width),
    });
    Some((units, pieces))
}

/// The stretch of a piece measured `own` wide, as the canvas backend scales its pieces: the span to the next piece
/// over the measured width, left at 1 for CJK, tab or degenerate pieces and outside 0.75 to 1.45.
fn piece_stretch(piece: &Piece, text: &[u16], own: f64) -> f64 {
    let cjk = char::decode_utf16(text.iter().copied())
        .filter_map(Result::ok)
        .any(is_cjk);
    let tab = text.contains(&u16::from(b'\t'));
    let width = piece.end_x - f64::from(piece.x);
    let fit = if cjk || tab || own <= 0.0 || width <= 0.0 {
        1.0
    } else {
        width / own
    };
    if (fit - 1.0).abs() < 0.001 || !(FIT_MIN..=FIT_MAX).contains(&fit) {
        1.0
    } else {
        fit
    }
}

/// The glyphs to paint for a run laid out on another family's widths: each piece drawn from its own shaping,
/// stretched to its span, as the canvas backend draws it, so what is measured is what is painted. `None` for a run
/// whose glyphs follow their own advances, which paints as laid out.
fn fitted_pieces(
    run: &PositionedTextRun,
    baseline: f32,
    shape_piece: impl Fn(&str) -> Option<Vec<ShapedGlyph>>,
) -> Option<Vec<FittedGlyph>> {
    let (units, pieces) = pieces(run)?;
    let glyphs = &run.glyphs;
    let mut placed = Vec::with_capacity(glyphs.len());
    for piece in &pieces {
        let text = &units[piece.text_start.min(units.len())..piece.text_end.min(units.len())];
        let laid_out = &glyphs[piece.glyph_start..piece.glyph_end];
        if text.contains(&u16::from(b'\t')) {
            placed.extend(laid_out.iter().map(|glyph| FittedGlyph {
                glyph_id: glyph.glyph_id,
                x: glyph.x + glyph.x_offset,
                y: glyph.y_offset,
                stretch: 1.0,
            }));
            continue;
        }
        let shaped = shape_piece(&String::from_utf16_lossy(text));
        let own: f32 = match &shaped {
            Some(shaped) => shaped.iter().map(|glyph| glyph.x_advance).sum(),
            None => laid_out.iter().map(|glyph| glyph.advance).sum(),
        };
        let stretch = piece_stretch(piece, text, f64::from(own)) as f32;
        let mut pen = piece.x;
        match shaped {
            Some(shaped) => {
                for glyph in shaped {
                    placed.push(FittedGlyph {
                        glyph_id: glyph.glyph_id,
                        x: pen + glyph.x_offset * stretch,
                        y: baseline + glyph.y_offset,
                        stretch,
                    });
                    pen += glyph.x_advance * stretch;
                }
            }
            None => {
                for glyph in laid_out {
                    placed.push(FittedGlyph {
                        glyph_id: glyph.glyph_id,
                        x: pen + glyph.x_offset * stretch,
                        y: glyph.y_offset,
                        stretch,
                    });
                    pen += glyph.advance * stretch;
                }
            }
        }
    }
    Some(placed)
}

/// The underline geometry the canvas backend draws, so raster and browser
/// underline at the same offset and weight.
fn paint_underline(
    pixmap: &mut Pixmap,
    run: &PositionedTextRun,
    baseline: f32,
    paint: &Paint<'_>,
    transform: Transform,
    clip: Option<&Mask>,
) {
    let Some(rect) = Rect::from_xywh(
        run.x,
        baseline + run.font_size_px * 0.08,
        run.width,
        1.0_f32.max(run.font_size_px * 0.05),
    ) else {
        return;
    };
    pixmap.fill_rect(rect, paint, transform, clip);
}

/// Shape and centre one short label inside `rect`, for the fallback boxes the
/// layout pass emits in place of tables and empty placeholders.
#[allow(clippy::too_many_arguments)]
pub(crate) fn paint_centered_label(
    pixmap: &mut Pixmap,
    fonts: &FontStore,
    cache: &mut GlyphCache,
    font: FontId,
    label: &str,
    size_px: f32,
    color: Color,
    rect: Rect,
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    let glyphs = shape(fonts, font, label, size_px, &[]).map_err(|error| error.to_string())?;
    let width: f32 = glyphs.iter().map(|glyph| glyph.x_advance).sum();
    let metrics = fonts.metrics(font).map_err(|error| error.to_string())?;
    let upem = f32::from(metrics.units_per_em);
    if upem <= 0.0 {
        return Err("font has no units per em".to_string());
    }
    let ascent = f32::from(metrics.hhea_ascender) / upem * size_px;
    let descent = f32::from(metrics.hhea_descender) / upem * size_px;
    let baseline = rect.y() + rect.height() / 2.0 + (ascent + descent) / 2.0;

    let mut paint = Paint::default();
    paint.set_color(color);
    paint.anti_alias = true;

    let mut pen = rect.x() + (rect.width() - width) / 2.0;
    for glyph in &glyphs {
        paint_glyph(
            pixmap,
            fonts,
            cache,
            font,
            glyph.glyph_id,
            size_px,
            pen + glyph.x_offset,
            baseline + glyph.y_offset,
            &paint,
            transform,
            clip,
        )?;
        pen += glyph.x_advance;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn paint_glyph(
    pixmap: &mut Pixmap,
    fonts: &FontStore,
    cache: &mut GlyphCache,
    font: FontId,
    glyph_id: u32,
    size_px: f32,
    x: f32,
    y: f32,
    paint: &Paint<'_>,
    transform: Transform,
    clip: Option<&Mask>,
) -> Result<(), String> {
    let cached = cached_glyph(cache, fonts, font, glyph_id)?;
    let Some(path) = &cached.path else {
        return Ok(());
    };
    let scale = size_px / cached.upem;
    exav_render_ooxml::ooxml_raster::fill_glyph(pixmap, path, scale, x, y, transform, paint, clip);
    Ok(())
}

fn cached_glyph<'a>(
    cache: &'a mut GlyphCache,
    fonts: &FontStore,
    font: FontId,
    glyph_id: u32,
) -> Result<&'a exav_render_ooxml::ooxml_raster::CachedGlyph, String> {
    cache.inner.lookup(
        fonts,
        font,
        glyph_id,
        || {
            u16::try_from(glyph_id)
                .map_err(|_| format!("glyph id {glyph_id} exceeds the font outline range"))
        },
        outline_path,
    )
}

fn outline_path(commands: &[PathCmd]) -> Result<Option<Path>, String> {
    Ok(exav_render_ooxml::ooxml_raster::outline_path(commands))
}

