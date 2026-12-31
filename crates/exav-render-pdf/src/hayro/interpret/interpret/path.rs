use crate::hayro::interpret::budget::Held;
use crate::hayro::interpret::context::{Context, path_as_rect};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::util::{BezPathExt, Float32Ext, x_y_advances};
use crate::hayro::interpret::{BlendMode, DrawMode, FillRule, StrokeProps};
use kurbo::{BezPath, Cap, Join, PathEl};

/// The share of the ink a fill of no area is drawn with.
const FLAT_FILL_INK: f32 = 0.25;

pub(crate) fn fill_path<'a>(
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    fill_rule: FillRule,
) {
    fill_path_impl(context, device, fill_rule, None);
    end_path(context, device);
}

pub(crate) fn stroke_path<'a>(context: &mut Context<'a>, device: &mut dyn Device<'a>) {
    stroke_path_impl(context, device, None);
    end_path(context, device);
}

pub(crate) fn fill_stroke_path<'a>(
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    fill_rule: FillRule,
) {
    // Where the stroke lets something through, what it lets through is the
    // backdrop and not the fill: the two are a knockout group (ISO 32000-2
    // 11.7.4.4).
    let compositing = context.compositing();
    let group = !context.path().elements().is_empty()
        && (context.stroke_paint().alpha < 1.0
            || compositing.blend_mode != BlendMode::Normal
            || compositing.soft_mask.is_some());
    if group {
        context.announce_layers(device);
        device.push_transparency_group(1.0, None, BlendMode::Normal, false, true);
    }
    fill_path_impl(context, device, fill_rule, None);
    stroke_path_impl(context, device, None);
    if group {
        device.pop_transparency_group();
    }
    end_path(context, device);
}

pub(crate) fn end_path<'a>(context: &mut Context<'a>, device: &mut dyn Device<'a>) {
    if let Some(clip) = context.clip_mut().take()
        && !context.path().elements().is_empty()
    {
        // The path ends here: transformed where it is, not copied.
        let mut clip_path = std::mem::take(context.path_mut());
        clip_path.apply_affine(context.ctm());
        *context.path_mut() = context.push_clip_path(clip_path, clip, device);
    }

    context.clear_path();
}

pub(crate) fn close_path(context: &mut Context<'_>) {
    // Avoids artifacts (issue 157), though it causes odd lines in pdftc_900k_0907.
    if !matches!(
        context.path().elements().last(),
        None | Some(PathEl::ClosePath)
    ) && context.grow_path(1)
    {
        context.path_mut().close_path();

        *(context.last_point_mut()) = *context.sub_path_start();
    }
}

pub(crate) fn fill_path_impl<'a>(
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    fill_rule: FillRule,
    path: Option<&BezPath>,
) {
    context.announce_layers(device);

    let props = context.draw_props(false);

    let mut draw = |path: &BezPath| {
        // pdf.js issue 4260: Replace zero-sized paths with a small stroke instead.
        // The stroke is of width 0: a hairline, one device pixel at any zoom. A
        // fill of no area has less ink than a stroke, as Chrome draws it.
        let bbox = path.fast_bounding_box();
        let (x_advance, y_advance) = x_y_advances(&props.transform);
        match (
            ((bbox.width() * x_advance.length()) as f32).is_nearly_zero(),
            ((bbox.height() * y_advance.length()) as f32).is_nearly_zero(),
        ) {
            (false, false) => {
                let draw_mode = DrawMode::Fill(fill_rule);
                if let Some(rect) = path_as_rect(path) {
                    device.draw_rect(&rect, props.clone(), &draw_mode);
                } else {
                    device.draw_path(path, props.clone(), &draw_mode);
                }
            }
            _ => {
                let mut path = BezPath::new();
                path.move_to((bbox.x0, bbox.y0));
                path.line_to((bbox.x1, bbox.y1));

                let stroke_props = StrokeProps {
                    line_width: 0.0,
                    line_join: Join::Bevel,
                    line_cap: Cap::Butt,
                    ..Default::default()
                };

                let mut props = props.clone();
                props.paint.fade(FLAT_FILL_INK);
                device.draw_path(&path, props, &DrawMode::Stroke(stroke_props));
            }
        };
    };

    match path {
        None => draw(context.path()),
        Some(path) => draw(path),
    };
}

pub(crate) fn stroke_path_impl<'a>(
    context: &mut Context<'a>,
    device: &mut dyn Device<'a>,
    path: Option<&BezPath>,
) {
    context.announce_layers(device);

    let stroke_props = context.stroke_props().clone();
    let props = context.draw_props(true);

    let path = path.unwrap_or(context.path());
    // The split is a copy of the path and more.
    let mut copy = Held::new(&context.settings.memory);
    if stroke_props.line_cap != Cap::Butt && !copy.take(2 * size_of_val(path.elements())) {
        return;
    }
    // A butt cap paints nothing at no length, whatever draws it.
    let mut split = (stroke_props.line_cap != Cap::Butt)
        .then(|| split_degenerate(path))
        .flatten();

    // PDF 32000-1 8.5.3.2: a subpath of no length is a filled circle with
    // round caps and nothing with the others. A dash pattern must not take the
    // circle away, so under one the marks are stroked solid on their own;
    // else they are part of the one stroke.
    if let Some((rest, dots)) = &mut split
        && stroke_props.line_cap == Cap::Round
        && !dots.elements().is_empty()
    {
        if stroke_props.dash_array.is_empty() {
            for &el in dots.elements() {
                rest.push(el);
            }
        } else {
            let solid = StrokeProps {
                dash_array: Default::default(),
                ..stroke_props.clone()
            };
            device.draw_path(dots, props.clone(), &DrawMode::Stroke(solid));
        }
    }
    let path = split.as_ref().map_or(path, |(rest, _)| rest);

    // A rectangle does not say where its path starts or which way it runs,
    // which dashes follow.
    let rect = (stroke_props.dash_array.is_empty())
        .then(|| path_as_rect(path))
        .flatten();
    let draw_mode = DrawMode::Stroke(stroke_props);
    if let Some(rect) = rect {
        device.draw_rect(&rect, props, &draw_mode);
    } else if !path.elements().is_empty() {
        device.draw_path(path, props, &draw_mode);
    }
}

/// `path` without its subpaths of no length, and a mark at the place of each
/// that paints with round caps: one that has a segment or is closed, not a
/// lone `m`. `None` when there is no such subpath.
fn split_degenerate(path: &BezPath) -> Option<(BezPath, BezPath)> {
    let elements = path.elements();
    let mut split: Option<(BezPath, BezPath)> = None;
    let mut start = 0;
    while start < elements.len() {
        let end = elements[start + 1..]
            .iter()
            .position(|el| matches!(el, PathEl::MoveTo(_)))
            .map_or(elements.len(), |n| start + 1 + n);
        let subpath = &elements[start..end];
        let degenerate = match subpath[0] {
            PathEl::MoveTo(p) => subpath[1..].iter().all(|el| match *el {
                PathEl::LineTo(a) => a == p,
                PathEl::QuadTo(a, b) => a == p && b == p,
                PathEl::CurveTo(a, b, c) => a == p && b == p && c == p,
                PathEl::ClosePath => true,
                PathEl::MoveTo(_) => false,
            }),
            _ => false,
        };
        if degenerate {
            let (_, dots) = split.get_or_insert_with(|| {
                (
                    BezPath::from_vec(elements[..start].to_vec()),
                    BezPath::new(),
                )
            });
            if let PathEl::MoveTo(p) = subpath[0]
                && subpath.len() > 1
            {
                dots.move_to(p);
                // kurbo drops a segment unless it has some length.
                dots.line_to((p.x + 0.0001, p.y));
            }
        } else if let Some((rest, _)) = &mut split {
            for &el in subpath {
                rest.push(el);
            }
        }
        start = end;
    }
    split
}
