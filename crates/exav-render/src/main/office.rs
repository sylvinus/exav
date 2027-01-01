//! The pages, sheets and slides of an Office file, for the command.
//!
//! The renderer draws pages at one scale, and a page's size is known only once it
//! is drawn. With `--scale` or `--dpi` the pages are drawn
//! once. A size in pixels needs a first pass that measures them, then one for
//! each scale it comes to. A region is cut out of the whole page.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::ops::ControlFlow;

use exav_render::draw::{DrawLimits, Drawn};
use exav_render::fonts;
use exav_render::office_draw::{self, Kind, MAX_PIXELS, MAX_SIDE, POINT_SCALE};
use exav_render::view::{self, Plan, Size};

use super::{
    Cli, NOT_DRAWN, WHOLE, WITH_GAPS, asked_pages, check_pixels, is_pdf, not_written, passwords,
    png_writer, read_view, size_flag, targets, write_picture,
};

/// What Office file `data` is. A PDF with bytes before its header is none.
pub(super) fn kind(data: &[u8]) -> Option<Kind> {
    let archive = data.starts_with(b"PK") || data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]);
    if is_pdf(data) && !archive {
        return None;
    }
    office_draw::kind(data)
}

/// The part of `page` that `plan` shows, as PNG into `out`; `background` where
/// the page is not.
fn write_part(
    cli: &Cli,
    page: &Drawn,
    plan: &Plan,
    background: [u8; 3],
    out: &mut dyn Write,
) -> Result<(), String> {
    // For each pixel of the picture, that of the page along one side. A picture
    // that ends where the page does may be a pixel past it by rounding: the
    // page's last one is repeated.
    let along = |origin: f64, length: u32, side: u16| -> Vec<Option<usize>> {
        let start = origin.round() as i64;
        let side = i64::from(side);
        let end = start.saturating_add(i64::from(length));
        let rounded = end <= side + 1;
        (start..end)
            .map(|at| {
                let at = if rounded { at.min(side - 1) } else { at };
                usize::try_from(at).ok().filter(|_| at < side)
            })
            .collect()
    };
    let columns = along(plan.origin[0], plan.width, page.width);
    let rows = along(plan.origin[1], plan.height, page.height);
    let size = [plan.width, plan.height];
    let mut writer = png_writer(cli, out, size, png::ColorType::Rgb)?;
    let mut stream = writer.stream_writer().map_err(not_written)?;
    let mut line = Vec::with_capacity(columns.len() * 3);
    let wide = usize::from(page.width) * 4;
    for row in rows {
        let from = row.and_then(|y| page.pixels.get(y * wide..(y + 1) * wide));
        line.clear();
        for column in &columns {
            let pixel = from
                .zip(*column)
                .and_then(|(from, x)| from.get(x * 4..x * 4 + 3));
            line.extend_from_slice(pixel.unwrap_or(&background));
        }
        stream.write_all(&line).map_err(not_written)?;
    }
    stream.finish().map_err(not_written)
}

pub(super) fn run(cli: &Cli, data: &[u8], kind: Kind, limits: &DrawLimits) -> Result<u8, String> {
    if cli.xrefs.is_some() {
        return Err("--xrefs: not for an Office file".into());
    }
    let shown = cli.file.display();
    let asked = read_view(cli, limits, view::Of::Office)?;
    let background = match asked.background {
        None => [255; 3],
        Some([r, g, b, 255]) => [r, g, b],
        Some(_) => {
            return Err(
                "background: an Office file's pages are opaque paper: a transparent \
                        background is not available"
                    .into(),
            );
        }
    };
    let (from, ranges) = asked_pages(cli, &asked)?;
    let wanted = |page: u32| ranges.iter().any(|r| r.contains(&page));
    let last = ranges.iter().map(|r| *r.end()).max().unwrap_or(1);
    // The number of pages is not known yet: the first two asked for say whether
    // the output takes several, each later one is looked at when written.
    let mut first: Vec<u32> = ranges.iter().flat_map(|r| r.clone().take(2)).collect();
    first.sort_unstable();
    first.dedup();
    first.truncate(2);
    targets(cli, &first)?;

    let max = limits.max_buffer_bytes.unwrap_or(u64::MAX);
    let slides = usize::try_from(last).unwrap_or(usize::MAX);
    let opened = office_draw::open(data, kind, &passwords(cli, limits)?, max, slides)
        .map_err(|e| format!("{shown}: {e}"))?;
    let faces = fonts::office(&cli.fonts, cli.max_font_files()?, max)
        .map_err(|e| format!("--fonts {e}"))?;

    let mut missing: BTreeSet<String> = opened.warnings.iter().cloned().collect();
    // Draws at `scale` pixels a point. An error when a page asked for is past
    // the end of the file.
    let mut pass = |scale: f64, each: &mut (dyn FnMut(u32, Drawn) + Send)| -> Result<(), String> {
        let from_one = |number: usize| u32::try_from(number).unwrap_or(u32::MAX).saturating_add(1);
        let mut give = |number: usize, page: Drawn| {
            let number = from_one(number);
            each(number, page);
            if number >= last {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let done = office_draw::pages(
            &opened.bytes,
            opened.package,
            &faces,
            scale * POINT_SCALE,
            limits,
            &|number| wanted(from_one(number)),
            &mut give,
        )
        .map_err(|e| format!("{shown}: {e}"))?;
        missing.extend(done.missing.iter().map(|why| why.to_string()));
        let count = opened.slides.unwrap_or(done.count);
        if slides > count {
            return Err(if done.left_out {
                format!("{from} {last}: not drawn: {count} page(s) of the file could be")
            } else {
                format!("{from} {last}: the file has {count} page(s)")
            });
        }
        Ok(())
    };
    let points =
        |page: &Drawn, scale: f64| [page.width, page.height].map(|n| (f64::from(n) / scale) as f32);
    let flag = size_flag(cli).or((!asked.has_size()).then_some(Size::Scale(1.0)));
    let plan = |size: [f32; 2]| -> Result<Plan, String> {
        let plan = view::plan(&asked, size, flag, limits.max_output_pixels)?;
        check_pixels(plan.width, plan.height, limits)?;
        let [width, height] = size.map(|n| (f64::from(n) * plan.scale).round());
        if width.max(height) > f64::from(MAX_SIDE) || width * height > MAX_PIXELS as f64 {
            return Err(format!(
                "the whole page would be {width} x {height} pixels, over the {MAX_SIDE} a side \
                 and {MAX_PIXELS} in all that an Office file is drawn at"
            ));
        }
        Ok(plan)
    };

    let mut sizes = BTreeMap::new();
    let mut scales = Vec::new();
    if let Some(Size::Scale(scale)) = flag {
        if !(scale.is_finite() && scale > 0.0) {
            return Err("the scale, resolution and width must be over 0".into());
        }
        scales.push(scale);
    } else {
        let scale = 1.0 / POINT_SCALE;
        pass(scale, &mut |number, page| {
            sizes.insert(number, points(&page, scale));
        })?;
        for size in sizes.values() {
            if let Ok(plan) = plan(*size)
                && !scales.contains(&plan.scale)
            {
                scales.push(plan.scale);
            }
        }
    }

    let mut status = WHOLE;
    // The pages written, and those said not to be.
    let mut done = HashSet::new();
    let failed = |number: u32, why: &str| {
        eprintln!("exav-render: page {number}: not drawn{why}");
    };
    for (&number, size) in &sizes {
        if let Err(e) = plan(*size) {
            failed(number, &format!(": {e}"));
            done.insert(number);
            status = NOT_DRAWN;
        }
    }
    for scale in scales {
        pass(scale, &mut |number, page| {
            if done.contains(&number) {
                return;
            }
            let size = sizes.get(&number).copied();
            let written = match plan(size.unwrap_or_else(|| points(&page, scale))) {
                // Another pass draws it.
                Ok(plan) if plan.scale != scale => return,
                Ok(plan) => targets(cli, &[number]).and_then(|target| {
                    let target = target.first().and_then(Option::as_deref);
                    write_picture(target, &mut |out| {
                        write_part(cli, &page, &plan, background, out).map(|()| true)
                    })
                }),
                Err(e) => Err(e),
            };
            if let Err(e) = written {
                failed(number, &format!(": {e}"));
                status = NOT_DRAWN;
            }
            done.insert(number);
        })?;
    }
    // Every pass reached the last page asked for.
    for number in (1..=last).filter(|&n| wanted(n) && !done.contains(&n)) {
        failed(number, "");
        status = NOT_DRAWN;
    }
    for why in &missing {
        eprintln!("exav-render: {why}");
    }
    if !missing.is_empty() {
        status = status.max(WITH_GAPS);
    }
    Ok(status)
}
