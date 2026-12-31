use crate::hayro::cmap::WritingMode;
use crate::hayro::interpret::budget::Held;
use crate::hayro::interpret::context::{Context, LONG_LIST};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::font::{
    Glyph, GlyphRun, PositionedGlyph, Type3Glyph, UNITS_PER_EM, get_glyph,
};
use crate::hayro::interpret::interpret::state::TextStateFont;
use crate::hayro::interpret::{CacheKey, DrawMode, FillRule, InterpreterWarning};
use crate::hayro::syntax::object;
use crate::hayro::syntax::page::Resources;
use kurbo::{Affine, BezPath, PathEl, Point};

/// The glyphs between two times the page's time is asked.
const ASK_EVERY: u32 = 1024;

pub(crate) fn show_text_string<'a>(
    ctx: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    resources: &Resources<'a>,
    text: &object::String<'_>,
) {
    begin_glyph_run(ctx);
    append_text_string(ctx, resources, text);
    show_glyph_run(ctx, device);
}

pub(crate) fn begin_glyph_run(ctx: &mut Context<'_>) {
    if ctx.text_state().font.is_none() {
        ctx.text_state_mut().font = ctx.fallback_font();
    }
    ctx.glyph_scratch.clear();
}

pub(crate) fn append_text_string<'a>(
    ctx: &mut Context<'a>,
    resources: &Resources<'a>,
    text: &object::String<'_>,
) {
    let Some(font) = ctx.text_state().font.clone() else {
        return;
    };

    let bytes = text.as_bytes();

    let show_glyphs = matches!(font, TextStateFont::Font(_))
        || (matches!(font, TextStateFont::Fallback(_)) && bytes.is_ascii());
    let told = ctx.settings.missing_glyphs
        && !matches!(ctx.text_state().render_mode, TextRenderingMode::Invisible);
    let mut lacked = !show_glyphs && !bytes.is_empty();
    // A program that cannot be read is said also to a reader of text: without
    // `ToUnicode` it takes characters from the program.
    let unread = !bytes.is_empty()
        && matches!(&font, TextStateFont::Font(f) if f.program_unread())
        && !(ctx.settings.missing_glyphs
            && matches!(ctx.text_state().render_mode, TextRenderingMode::Invisible));

    let mut cur_idx = 0;
    let mut shown = 0u32;
    while cur_idx < bytes.len() {
        // One operator may show any number of glyphs: the time and the room
        // are asked here as between operators.
        shown = shown.wrapping_add(1);
        if ctx.settings.memory.is_refused()
            || (shown.is_multiple_of(ASK_EVERY)
                && ctx.settings.stop.as_ref().is_some_and(|stop| stop()))
        {
            break;
        }
        let code = font.read_code(bytes, cur_idx);
        cur_idx += code.len as usize;

        if show_glyphs {
            let origin_displacement = font.origin_displacement(code);
            let glyph_id = font.map_code(code);
            let stretch = font.glyph_stretch(glyph_id, code);
            let transform = ctx.text_state().full_transform()
                * Affine::scale(1.0 / UNITS_PER_EM as f64)
                * Affine::translate(origin_displacement)
                * Affine::scale_non_uniform(stretch, 1.0);
            lacked = lacked || told && (font.lacks(code, glyph_id) || font.guesses(code));
            let glyph = get_glyph(&font, glyph_id, code, ctx, resources);
            // The transform stretches the horizontal axis: undone here.
            let width = font.code_advance(code);
            let advance = if !font.is_horizontal() {
                width.y
            } else if stretch > 0.0 {
                width.x / stretch
            } else {
                0.0
            };

            let boxed = match &glyph {
                Glyph::Outline(_) => 0,
                Glyph::Type3(_) => size_of::<Type3Glyph<'_>>(),
            };
            let size = size_of::<PositionedGlyph<'_>>() + boxed;
            if !ctx.scratch_held.room(ctx.glyph_scratch.len() + 1, size) {
                break;
            }
            ctx.glyph_scratch.push(PositionedGlyph {
                glyph,
                transform,
                advance: advance as f32,
            });
        }

        ctx.text_state_mut().apply_code_advance(code);
    }

    if unread || (lacked && told) {
        (ctx.settings.warning_sink)(InterpreterWarning::UnsupportedFont);
    }
}

pub(crate) fn apply_glyph_run_adjustment(ctx: &mut Context<'_>, adjustment: f32) {
    ctx.text_state_mut().apply_adjustment(adjustment);
}

pub(crate) fn next_line(ctx: &mut Context<'_>, tx: f64, ty: f64) {
    let new_matrix = ctx.text_state_mut().text_line_matrix * Affine::translate((tx, ty));
    ctx.text_state_mut().text_line_matrix = new_matrix;
    ctx.text_state_mut().text_matrix = new_matrix;
}

pub(crate) fn show_glyph_run<'a>(ctx: &mut Context<'a>, device: &mut dyn Device<'a>) {
    if ctx.glyph_scratch.is_empty() {
        return;
    }

    ctx.announce_layers(device);

    let render_mode = ctx.text_state().render_mode;
    let stroke_props = ctx.stroke_props().clone();
    let fill_props = ctx.draw_props(false);
    let stroke_draw_props = ctx.draw_props(true);

    let writing_mode = if ctx.text_state().font_horizontal() {
        WritingMode::Horizontal
    } else {
        WritingMode::Vertical
    };

    {
        let run = GlyphRun {
            glyphs: &ctx.glyph_scratch,
            writing_mode,
        };

        if matches!(
            render_mode,
            TextRenderingMode::Clip
                | TextRenderingMode::FillAndClip
                | TextRenderingMode::StrokeAndClip
                | TextRenderingMode::FillAndStrokeAndClip
        ) {
            for (shown, glyph) in (1u32..).zip(run.glyphs()) {
                let out_of_time = shown.is_multiple_of(ASK_EVERY)
                    && ctx.settings.stop.as_ref().is_some_and(|stop| stop());
                if out_of_time || !clip_glyph(&mut ctx.text_clip, &mut ctx.text_clip_held, glyph) {
                    break;
                }
            }
        }

        match render_mode {
            TextRenderingMode::Invisible => {
                // Invisible text still reaches the device, e.g. for text extraction.
                device.draw_glyph_run(&run, fill_props, &DrawMode::Invisible);
            }
            TextRenderingMode::Clip => {
                // TODO: Pass clipping-only text with its own draw mode, so that devices
                // can tell it apart from invisible text.
                device.draw_glyph_run(&run, fill_props, &DrawMode::Invisible);
            }
            _ if matches!(&*run.glyphs[0], Glyph::Type3(_)) => {
                device.draw_glyph_run(&run, fill_props, &DrawMode::Fill(FillRule::NonZero));
            }
            TextRenderingMode::Fill | TextRenderingMode::FillAndClip => {
                device.draw_glyph_run(&run, fill_props, &DrawMode::Fill(FillRule::NonZero));
            }
            TextRenderingMode::Stroke | TextRenderingMode::StrokeAndClip => {
                device.draw_glyph_run(&run, stroke_draw_props, &DrawMode::Stroke(stroke_props));
            }
            // One paint for both is how text is made bold without a bold font.
            TextRenderingMode::FillStroke | TextRenderingMode::FillAndStrokeAndClip
                if fill_props.paint.cache_key() == stroke_draw_props.paint.cache_key()
                    && fill_props.paint.ink_key() == stroke_draw_props.paint.ink_key() =>
            {
                let mode = DrawMode::FillAndStroke(FillRule::NonZero, stroke_props);
                device.draw_glyph_run(&run, fill_props, &mode);
            }
            TextRenderingMode::FillStroke | TextRenderingMode::FillAndStrokeAndClip => {
                device.draw_glyph_run(&run, fill_props, &DrawMode::Fill(FillRule::NonZero));
                device.draw_glyph_run(&run, stroke_draw_props, &DrawMode::Stroke(stroke_props));
            }
        }
    }

    if ctx.scratch_held.bytes() > LONG_LIST {
        ctx.glyph_scratch = Vec::new();
        ctx.scratch_held.release();
    } else {
        ctx.glyph_scratch.clear();
    }
}

/// Adds the outline of `glyph` to `clip_path`. `false`: there is no room.
fn clip_glyph(clip_path: &mut BezPath, held: &mut Held, glyph: &PositionedGlyph<'_>) -> bool {
    match &**glyph {
        Glyph::Outline(outline_glyph) => {
            let outline = glyph.transform() * outline_glyph.outline();
            let len = clip_path.elements().len() + outline.elements().len().max(2);
            if !held.room(len, size_of::<PathEl>()) {
                return false;
            }
            if outline.segments().next().is_some() {
                clip_path.extend(outline);
            } else {
                // A glyph with nothing to draw still makes the text a clip: a
                // clip of only such glyphs lets nothing through.
                let origin = glyph.transform() * Point::ORIGIN;
                clip_path.move_to(origin);
                clip_path.line_to(origin);
            }
        }
        Glyph::Type3(_) => {}
    }
    true
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) enum TextRenderingMode {
    #[default]
    Fill,
    Stroke,
    FillStroke,
    Invisible,
    FillAndClip,
    StrokeAndClip,
    FillAndStrokeAndClip,
    Clip,
}
