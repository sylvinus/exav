// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::xlsx_render::{
    DisplayList, DrawCmd, GeometryPathCommand, GridMeta, Margins, PaperSize, PrintPage, Rect,
    scaled,
};

/// Range-local lists and the unscaled width and height of the repeated tracks in points.
#[derive(Debug, Default)]
pub struct PrintPageBands {
    pub corner: Option<DisplayList>,
    pub title_rows: Option<DisplayList>,
    pub title_cols: Option<DisplayList>,
    pub body: Option<DisplayList>,
    pub repeated_size_pt: (f64, f64),
    pub header_footer: Vec<DrawCmd>,
}

/// Rounds physical paper dimensions up to whole output pixels.
pub fn paper_size_pixels(paper: PaperSize, dpi: u32) -> (u32, u32) {
    let pixels = |points: f64| (points * f64::from(dpi) / 72.0).ceil() as u32;
    (pixels(paper.width_pt), pixels(paper.height_pt))
}

/// Converts consecutive 96-DPI grid edges into track sizes in points.
pub fn track_sizes_pt(offsets: impl IntoIterator<Item = f32>) -> Vec<f64> {
    let mut offsets = offsets.into_iter();
    let Some(first) = offsets.next() else {
        return Vec::new();
    };
    offsets
        .scan(first, |previous, next| {
            let size = next - *previous;
            *previous = next;
            Some(f64::from(size) * 72.0 / 96.0)
        })
        .collect()
}

/// Composes the four range-local bands on a white sheet of paper.
pub fn compose_print_page(
    page: &PrintPage,
    paper_px: (u32, u32),
    dpi: u32,
    margins: Margins,
    bands: PrintPageBands,
) -> DisplayList {
    let (width, height) = (paper_px.0 as f32, paper_px.1 as f32);
    let mut frame = DisplayList {
        width,
        height,
        commands: vec![DrawCmd::FillRect {
            x: 0.0,
            y: 0.0,
            w: width,
            h: height,
            color: "#ffffff".into(),
            clip: None,
        }],
        grid: GridMeta::default(),
        hyperlinks: Vec::new(),
        charts: Vec::new(),
        truncated: false,
    };

    let pixels = |points: f64| (points * f64::from(dpi) / 72.0) as f32;
    let (x, y) = page.content_origin_pt;
    let (content_width, content_height) = page.content_size_pt;
    let (title_width, title_height) = bands.repeated_size_pt;
    let xs = [
        pixels(x),
        pixels(x + title_width * page.scale),
        pixels(x + content_width),
    ];
    let ys = [
        pixels(y),
        pixels(y + title_height * page.scale),
        pixels(y + content_height),
    ];
    let printable_right = pixels(page.paper.width_pt - margins.right).min(width);
    let printable_bottom = pixels(page.paper.height_pt - margins.bottom).min(height);
    let scale = (page.scale * f64::from(dpi) / 96.0) as f32;
    for (band, col, row) in [
        (bands.corner, 0, 0),
        (bands.title_rows, 1, 0),
        (bands.title_cols, 0, 1),
        (bands.body, 1, 1),
    ] {
        let Some(band) = band else {
            continue;
        };
        frame.truncated |= band.truncated;
        let clip = Rect {
            x: xs[col],
            y: ys[row],
            w: xs[col + 1].min(printable_right) - xs[col],
            h: ys[row + 1].min(printable_bottom) - ys[row],
        };
        if clip.w > 0.0 && clip.h > 0.0 {
            let band = scaled(band, scale);
            frame
                .commands
                .extend(band.commands.into_iter().filter_map(|command| {
                    let clip = match &command {
                        DrawCmd::Line {
                            x1,
                            y1,
                            x2,
                            y2,
                            width,
                            clip: None,
                            ..
                        } => {
                            let reach = width / 2.0 + 0.5;
                            Rect {
                                w: clip
                                    .w
                                    .max(x1.max(*x2) + reach)
                                    .min(printable_right - clip.x),
                                h: clip
                                    .h
                                    .max(y1.max(*y2) + reach)
                                    .min(printable_bottom - clip.y),
                                ..clip
                            }
                        }
                        _ => clip,
                    };
                    place_command(command, clip)
                }));
            frame.hyperlinks.extend(band.hyperlinks);
            frame
                .charts
                .extend(band.charts.into_iter().filter_map(|mut chart| {
                    chart.rect = translate_rect(chart.rect, clip);
                    chart.clip = clip_to_band(chart.clip, clip)?;
                    Some(chart)
                }));
        }
    }
    frame.commands.extend(bands.header_footer);
    frame
}

fn translate_rect(rect: Rect, band: Rect) -> Rect {
    Rect {
        x: rect.x + band.x,
        y: rect.y + band.y,
        ..rect
    }
}

fn clip_to_band(clip: Rect, band: Rect) -> Option<Rect> {
    let clip = translate_rect(clip, band);
    let x = clip.x.max(band.x);
    let y = clip.y.max(band.y);
    let w = (clip.x + clip.w).min(band.x + band.w) - x;
    let h = (clip.y + clip.h).min(band.y + band.h) - y;
    (w > 0.0 && h > 0.0).then_some(Rect { x, y, w, h })
}

pub(crate) fn place_command(mut command: DrawCmd, band: Rect) -> Option<DrawCmd> {
    let clip = match &mut command {
        DrawCmd::FillRect { x, y, clip, .. } | DrawCmd::Image { x, y, clip, .. } => {
            *x += band.x;
            *y += band.y;
            clip
        }
        DrawCmd::PatternFill {
            x,
            y,
            origin_x,
            origin_y,
            clip,
            ..
        } => {
            *x += band.x;
            *y += band.y;
            *origin_x += band.x;
            *origin_y += band.y;
            clip
        }
        DrawCmd::Line {
            x1,
            y1,
            x2,
            y2,
            clip,
            ..
        } => {
            *x1 += band.x;
            *y1 += band.y;
            *x2 += band.x;
            *y2 += band.y;
            clip
        }
        DrawCmd::Path { commands, clip, .. } => {
            for command in commands {
                translate_path(command, f64::from(band.x), f64::from(band.y));
            }
            clip
        }
        DrawCmd::Text {
            x,
            y,
            clip,
            rotation_deg,
            rotation_box,
            number_format,
            ..
        } => {
            *x += band.x;
            *y += band.y;
            *rotation_box = rotation_box.map(|rect| translate_rect(rect, band));
            if rotation_deg.is_none()
                && let Some(layout) = number_format
            {
                layout.left += band.x;
            }
            *clip = clip_to_band(*clip, band)?;
            return Some(command);
        }
    };
    *clip = Some(match *clip {
        Some(clip) => clip_to_band(clip, band)?,
        None => band,
    });
    Some(command)
}

fn translate_path(command: &mut GeometryPathCommand, dx: f64, dy: f64) {
    let shift = |x: &mut f64, y: &mut f64| {
        *x += dx;
        *y += dy;
    };
    match command {
        GeometryPathCommand::Move { x, y } | GeometryPathCommand::Line { x, y } => shift(x, y),
        GeometryPathCommand::Quad { cpx, cpy, x, y } => {
            shift(cpx, cpy);
            shift(x, y);
        }
        GeometryPathCommand::Cubic {
            cp1x,
            cp1y,
            cp2x,
            cp2y,
            x,
            y,
        } => {
            shift(cp1x, cp1y);
            shift(cp2x, cp2y);
            shift(x, y);
        }
        GeometryPathCommand::Close => {}
    }
}

