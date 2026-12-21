//! The codes in what a page draws: shapes, not a picture. exav-unpack describes
//! the page as a [`Scene`]; the places where it holds many small, similar
//! shapes close together are drawn in grey at a few pixels to a module, each
//! on its own, and read as any picture is.
//!
//! A place is found from the scene alone. Each contour with few vertices, or
//! with only horizontal and vertical sides, votes for a module size: its
//! shortest side. The sizes that most contours vote for (at least
//! [`MIN_SHAPES`], the three finder patterns of a code being nine squares) are
//! module sizes, and the contours that voted for one, as near each other as
//! a few modules, make a place. A place is read when it is at least
//! [`MIN_MODULES`] modules across in both directions (a code is 21 or more)
//! and the shapes that voted have at least [`MIN_CORNERS`] corners to a cell
//! of the place (the data of a code is as light as it is dark: it has a
//! corner to about every other cell, drawn as squares, runs or one outline;
//! the ruled lines of a table have none to hundreds). The place is drawn
//! with a margin of [`QUIET`] modules, at [`PIXELS_PER_MODULE`] pixels to
//! a module of the size found, or 3 when that is too many for the pixel limit.
//!
//! Paint the drawing does not model is not hidden: a soft mask over a shape
//! that voted, or a shading over a place, says so.

use std::collections::HashMap;
use std::time::Instant;

use exav_unpack::{Gap, Picture, SOFT_MASK, Scene};

use super::{Found, Limits, Settings, find_in_levels, over_pixel_limit};
use crate::formats::scene::{Frame, Halt, Index, draw};

/// Contours that vote for a module size, at least, for it to be one.
const MIN_SHAPES: u64 = 9;
/// Modules a place is across, at least, in both directions.
const MIN_MODULES: f64 = 19.0;
/// Corners of the voting shapes to a cell (a square of a module's size) of a
/// place, at least.
const MIN_CORNERS: f64 = 0.2;
/// Modules of margin drawn around a place.
const QUIET: f64 = 4.0;
/// Pixels to a module, the first that fits the pixel limit.
const PIXELS_PER_MODULE: [f64; 2] = [4.0, 3.0];
/// Contours with more vertices than this vote only when they have no side
/// that is not horizontal or vertical.
const FEW_VERTICES: usize = 16;
/// Modules whose sizes differ by less than this ratio are one size.
const SAME_SIZE: f64 = 1.2;
/// The side of a module is at most this part of the page's.
const PAGE_MODULES: f64 = 19.0;

/// A contour that votes for a module size.
struct Voter {
    bounds: [f64; 4],
    /// Its shortest side.
    size: f64,
    /// Contours of a big outline count for the sides it has.
    weight: u64,
    /// Its vertices.
    corners: u64,
    soft_mask: bool,
}

/// A place the page holds a code may be in.
struct Place {
    /// Where the voters are: `[x0, y0, x1, y1]`.
    bounds: [f64; 4],
    module: f64,
    soft_mask: bool,
    shading: bool,
}

/// The text of the PDF `data` (cut at `cap` bytes) and the codes in what its
/// pages draw, from one interpretation of each page. `unpack` bounds what the
/// PDF's streams decompress to.
pub(super) fn read_pdf(
    data: &[u8],
    cap: usize,
    settings: &Settings,
    unpack: &exav_unpack::Limits,
) -> (exav_unpack::text::Extracted, Found) {
    let limits = settings.limits();
    let max_alloc = settings.max_alloc();
    let mut found = Found::default();
    let (text, gaps) = {
        let mut page = |number: usize, scene: Scene| {
            read_page(scene, number, &limits, max_alloc, &mut found);
            true
        };
        let mut drawing = exav_unpack::text::Drawing::new(&mut page);
        drawing.max_shapes = limits.max_shapes;
        drawing.max_pages = limits.max_pages;
        drawing.max_picture_pixels = limits.max_pixels;
        drawing.max_time = limits.max_time;
        let text = exav_unpack::text::extract_drawn(
            exav_unpack::text::Kind::Pdf,
            data,
            cap,
            unpack,
            &mut drawing,
        );
        (text, drawing.gaps)
    };
    for gap in gaps {
        match gap {
            Gap::Encrypted => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: an encrypted PDF that does not open with the empty password is \
                     not read"
                        .to_string()
                });
            }
            Gap::Screened => {
                found.cut.get_or_insert_with(|| {
                    "QR codes: a PDF with an image or a stream past the reading limits is not \
                     read"
                        .to_string()
                });
            }
            Gap::Unopened => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: the PDF cannot be opened to read its pages".to_string()
                });
            }
            Gap::Failed => {
                found.unread.get_or_insert_with(|| {
                    "QR codes: the PDF reader failed on this file".to_string()
                });
            }
            Gap::Pages => {
                let max = limits.max_pages.unwrap_or(0);
                found.cut.get_or_insert_with(|| {
                    format!(
                        "QR codes: a PDF of more than {max} pages: the rest are not read \
                         (--max-qr-pages)"
                    )
                });
            }
            _ => {}
        }
    }
    (text, found)
}

/// What reading the page's drawing found, added to `into`.
fn read_page(mut scene: Scene, number: usize, limits: &Limits, max_alloc: u64, into: &mut Found) {
    let deadline = super::deadline(limits);
    gaps(&scene, number, limits, into);
    for picture in std::mem::take(&mut scene.pictures) {
        merge(into, read_picture(&picture, number, limits, max_alloc));
    }
    if scene.fills.is_empty() {
        return;
    }
    let scene = &scene;
    let index = Index::new(scene);
    let mut done: Vec<[f64; 4]> = Vec::new();
    for place in places(scene, limits, deadline, into, number) {
        // A place inside one read already is read once.
        if done.iter().any(|d| mostly_in(place.bounds, *d)) {
            continue;
        }
        done.push(place.bounds);
        if let Some(why) = unmodelled(&place, number) {
            into.unread.get_or_insert(why);
        }
        let Some(frame) = frame_of(&place, limits, number, into) else {
            continue;
        };
        let pixels = match draw(scene, &index, &frame, max_alloc, deadline) {
            Ok(pixels) => pixels,
            Err(Halt::Memory) => {
                into.cut.get_or_insert_with(|| {
                    format!("QR codes: the search needs more than {max_alloc} bytes of memory")
                });
                continue;
            }
            Err(Halt::Deadline) => {
                into.cut
                    .get_or_insert_with(|| took_too_long(limits, number));
                return;
            }
        };
        let part = find_in_levels(
            frame.width,
            frame.height,
            pixels,
            max_alloc,
            limits,
            deadline,
        );
        merge(into, part);
    }
}

/// The codes in a picture drawn inline on page `number`, read as an image
/// object of the file is, under the same limits.
fn read_picture(picture: &Picture, number: usize, limits: &Limits, max_alloc: u64) -> Found {
    let mut found = super::search_image(&picture.data, picture.raster.as_ref(), max_alloc, limits)
        .unwrap_or_else(|| Found {
            unread: Some(super::NOT_DECODED.to_string()),
            ..Found::default()
        });
    for why in [&mut found.cut, &mut found.unread].into_iter().flatten() {
        why.push_str(&format!(" (an inline picture of page {number})"));
    }
    found
}

fn took_too_long(limits: &Limits, number: usize) -> String {
    let ms = limits.max_time.map_or(0, |t| t.as_millis());
    format!("QR codes: page {number} took over {ms} ms to draw and read (--max-qr-millis)")
}

/// What the scene's own gaps say of the page, as the reasons it is not read
/// whole.
fn gaps(scene: &Scene, number: usize, limits: &Limits, into: &mut Found) {
    for gap in &scene.gaps {
        match gap {
            Gap::Shapes => {
                let max = limits.max_shapes.unwrap_or(0);
                into.cut.get_or_insert_with(|| {
                    format!(
                        "QR codes: page {number} draws more than {max} shapes \
                         (--max-qr-draw-ops)"
                    )
                });
            }
            Gap::Time => {
                into.cut
                    .get_or_insert_with(|| took_too_long(limits, number));
            }
            Gap::PicturePixels => {
                let max = limits.max_pixels.unwrap_or(0);
                into.cut.get_or_insert_with(|| {
                    format!(
                        "QR codes: the inline pictures of page {number} have more than {max} \
                         pixels (--max-qr-pixels)"
                    )
                });
            }
            Gap::HiddenLayer => {
                into.unread.get_or_insert_with(|| {
                    format!(
                        "QR codes: page {number} draws a layer that is hidden by default, \
                         which is not read"
                    )
                });
            }
            Gap::PictureUndecoded => {
                into.unread.get_or_insert_with(|| {
                    format!(
                        "QR codes: an inline picture of page {number} is not read (a filter that \
                         is not decoded, or data that does not decode)"
                    )
                });
            }
            Gap::Nesting => {
                into.unread.get_or_insert_with(|| {
                    format!(
                        "QR codes: page {number} nests Type 3 glyphs or tiling patterns deeper \
                         than the reader follows"
                    )
                });
            }
            Gap::PictureBytes => {
                into.cut.get_or_insert_with(|| {
                    format!(
                        "QR codes: the inline pictures of page {number} decode to more than the \
                         object limit (--max-object-bytes)"
                    )
                });
            }
            _ => {}
        }
    }
}

/// Why a place is read though paint covers it that is not drawn as a person
/// sees it.
fn unmodelled(place: &Place, number: usize) -> Option<String> {
    let cause = match (place.soft_mask, place.shading) {
        (true, true) => "a soft mask and a shading",
        (true, false) => "a soft mask",
        (false, true) => "a shading",
        (false, false) => return None,
    };
    Some(format!(
        "QR codes: page {number} has small shapes that may make a code under {cause}, which is \
         not drawn"
    ))
}

fn merge(into: &mut Found, part: Found) {
    for p in part.payloads {
        if !into.payloads.contains(&p) {
            into.payloads.push(p);
        }
    }
    if let Some(cut) = part.cut {
        into.cut.get_or_insert(cut);
    }
    if let Some(unread) = part.unread {
        into.unread.get_or_insert(unread);
    }
}

/// Whether `a` is at least four fifths inside `b`.
fn mostly_in(a: [f64; 4], b: [f64; 4]) -> bool {
    let area = |r: [f64; 4]| (r[2] - r[0]).max(0.0) * (r[3] - r[1]).max(0.0);
    let both = [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ];
    area(both) >= 0.8 * area(a)
}

/// The window to draw `place` in, at the first scale that fits the pixel
/// limit; else says why it is not drawn.
fn frame_of(place: &Place, limits: &Limits, number: usize, into: &mut Found) -> Option<Frame> {
    let m = place.module;
    let margin = QUIET * m;
    let (x, y) = (place.bounds[0] - margin, place.bounds[1] - margin);
    let (w, h) = (
        place.bounds[2] - place.bounds[0] + 2.0 * margin,
        place.bounds[3] - place.bounds[1] + 2.0 * margin,
    );
    if let Some(max) = limits.max_cells {
        let cells = (w / m).ceil() * (h / m).ceil();
        if cells > max as f64 {
            into.cut.get_or_insert_with(|| {
                format!(
                    "QR codes: a grid of {cells} cells on page {number}, over the {max}-cell \
                     limit (--max-qr-grid-cells)"
                )
            });
            return None;
        }
    }
    let mut over = None;
    for k in PIXELS_PER_MODULE {
        let scale = k / m;
        let (width, height) = ((w * scale).ceil() + 1.0, (h * scale).ceil() + 1.0);
        let pixels = width * height;
        // Over what a count can hold: no limit fits it.
        if pixels.is_nan() || pixels >= u64::MAX as f64 {
            continue;
        }
        match over_pixel_limit(pixels as u64, limits) {
            None => {
                return Some(Frame {
                    x,
                    y,
                    scale,
                    width: width as usize,
                    height: height as usize,
                });
            }
            Some(why) => over = Some(why),
        }
    }
    into.cut.get_or_insert_with(|| {
        over.unwrap_or_else(|| format!("QR codes: a drawing on page {number} is too large"))
    });
    None
}

/// The places of the page's shapes that may be a code, the likeliest first.
fn places(
    scene: &Scene,
    limits: &Limits,
    deadline: Option<Instant>,
    into: &mut Found,
    number: usize,
) -> Vec<Place> {
    let [px0, py0, px1, py1] = scene.bounds.map(f64::from);
    let page = (px1 - px0).min(py1 - py0);
    let voters = voters(scene, page / PAGE_MODULES);
    // Votes by size, in classes a `SAME_SIZE` ratio wide.
    let class = |size: f64| (size.ln() / SAME_SIZE.ln()).floor() as i32;
    let mut weight: HashMap<i32, u64> = HashMap::new();
    for v in &voters {
        *weight.entry(class(v.size)).or_default() += v.weight;
    }
    let of = |c: i32| weight.get(&c).copied().unwrap_or(0);
    // A class is a peak when it holds more than the one above it and no less
    // than the one below, and it and its neighbours hold enough.
    let mut peaks: Vec<(u64, i32)> = weight
        .keys()
        .map(|&c| (of(c - 1) + of(c) + of(c + 1), c))
        .filter(|&(w, c)| w >= MIN_SHAPES && of(c) >= of(c - 1) && of(c) > of(c + 1))
        .collect();
    peaks.sort_unstable_by_key(|&(w, c)| (std::cmp::Reverse(w), c));
    let mut out = Vec::new();
    for (_, c) in peaks {
        let members: Vec<&Voter> = voters
            .iter()
            .filter(|v| (class(v.size) - c).abs() <= 1)
            .collect();
        let mut sizes: Vec<f64> = members.iter().map(|v| v.size).collect();
        sizes.sort_unstable_by(f64::total_cmp);
        match cluster(scene, &members, sizes[sizes.len() / 2], deadline) {
            Ok(groups) => {
                for g in groups {
                    if let Some(place) = place_of(scene, &members, &g) {
                        out.push(place);
                    }
                }
            }
            Err(()) => {
                into.cut
                    .get_or_insert_with(|| took_too_long(limits, number));
                break;
            }
        }
    }
    out
}

/// The voters of the scene: a contour with few vertices, or whose sides are
/// all horizontal or vertical, whose shortest side is at most `most`.
fn voters(scene: &Scene, most: f64) -> Vec<Voter> {
    let mut out = Vec::new();
    for fill in &scene.fills {
        for contour in scene.contours(fill.contours.clone()) {
            let n = contour.len();
            let (mut lo, mut hi) = ([f64::MAX; 2], [f64::MIN; 2]);
            for p in contour {
                for k in 0..2 {
                    lo[k] = lo[k].min(f64::from(p[k]));
                    hi[k] = hi[k].max(f64::from(p[k]));
                }
            }
            let diagonal = (hi[0] - lo[0]).hypot(hi[1] - lo[1]);
            let (mut rectilinear, mut shortest) = (true, f64::MAX);
            for (i, &p) in contour.iter().enumerate() {
                let q = contour[(i + 1) % n];
                let (dx, dy) = (f64::from(q[0] - p[0]), f64::from(q[1] - p[1]));
                if dx.abs().min(dy.abs()) > 1e-3 * dx.abs().max(dy.abs()) {
                    rectilinear = false;
                }
                // Sides this short are the flattening of a curve.
                let length = dx.hypot(dy);
                if length > 1e-4 * diagonal {
                    shortest = shortest.min(length);
                }
            }
            if n > FEW_VERTICES && !rectilinear {
                continue;
            }
            if !(shortest > 0.0 && shortest <= most) {
                continue;
            }
            out.push(Voter {
                bounds: [lo[0], lo[1], hi[0], hi[1]],
                size: shortest,
                weight: if n > FEW_VERTICES { (n / 4) as u64 } else { 1 },
                corners: n as u64,
                soft_mask: fill.paint & SOFT_MASK != 0,
            });
        }
    }
    out
}

/// Which voters are near each other: their indexes, in groups. A voter is
/// near the ones whose boxes come within a few modules of it. `Err` when the
/// deadline came.
fn cluster(
    scene: &Scene,
    members: &[&Voter],
    module: f64,
    deadline: Option<Instant>,
) -> Result<Vec<Vec<usize>>, ()> {
    let [x0, y0, x1, y1] = scene.bounds.map(f64::from);
    let cell = (3.0 * module).max((x1 - x0).hypot(y1 - y0) / 1024.0);
    let columns = ((x1 - x0) / cell).ceil().max(1.0) as usize + 3;
    let rows = ((y1 - y0) / cell).ceil().max(1.0) as usize + 3;
    let mut owner = vec![u32::MAX; columns * rows];
    let mut parent: Vec<u32> = (0..members.len() as u32).collect();
    fn find(parent: &mut [u32], mut v: u32) -> u32 {
        while parent[v as usize] != v {
            parent[v as usize] = parent[parent[v as usize] as usize];
            v = parent[v as usize];
        }
        v
    }
    let at = |v: f64, origin: f64, count: usize| {
        (((v - origin) / cell).floor() as i64 + 1).clamp(0, count as i64 - 1) as usize
    };
    let mut marked = 0u64;
    for (k, v) in members.iter().enumerate() {
        let (c0, c1) = (
            at(v.bounds[0], x0, columns).saturating_sub(1),
            at(v.bounds[2], x0, columns) + 1,
        );
        let (r0, r1) = (
            at(v.bounds[1], y0, rows).saturating_sub(1),
            at(v.bounds[3], y0, rows) + 1,
        );
        for r in r0..=r1.min(rows - 1) {
            for c in c0..=c1.min(columns - 1) {
                let slot = &mut owner[r * columns + c];
                if *slot == u32::MAX {
                    *slot = k as u32;
                } else {
                    let (a, b) = (find(&mut parent, *slot), find(&mut parent, k as u32));
                    parent[a as usize] = b;
                }
            }
        }
        marked += ((r1 - r0 + 1) * (c1 - c0 + 1)) as u64;
        if marked >= 1 << 16 {
            marked = 0;
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(());
            }
        }
    }
    let mut groups: HashMap<u32, Vec<usize>> = HashMap::new();
    for k in 0..members.len() {
        let root = find(&mut parent, k as u32);
        groups.entry(root).or_default().push(k);
    }
    let mut out: Vec<Vec<usize>> = groups.into_values().collect();
    out.sort_unstable_by_key(|g| std::cmp::Reverse(g.len()));
    Ok(out)
}

/// The place a group of voters makes, when it is big enough and full enough:
/// its module is the middle size its voters give.
fn place_of(scene: &Scene, members: &[&Voter], group: &[usize]) -> Option<Place> {
    let mut sizes: Vec<f64> = group.iter().map(|&k| members[k].size).collect();
    sizes.sort_unstable_by(f64::total_cmp);
    let module = sizes[sizes.len() / 2];
    let (mut weight, mut corners) = (0u64, 0u64);
    let mut bounds = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
    let mut soft_mask = false;
    for &k in group {
        let v = members[k];
        weight += v.weight;
        corners += v.corners;
        soft_mask |= v.soft_mask;
        bounds = [
            bounds[0].min(v.bounds[0]),
            bounds[1].min(v.bounds[1]),
            bounds[2].max(v.bounds[2]),
            bounds[3].max(v.bounds[3]),
        ];
    }
    let (w, h) = (bounds[2] - bounds[0], bounds[3] - bounds[1]);
    let cells = (w / module) * (h / module);
    if weight < MIN_SHAPES
        || w < MIN_MODULES * module
        || h < MIN_MODULES * module
        || (corners as f64) < MIN_CORNERS * cells
    {
        return None;
    }
    let shading = scene.shadings.iter().any(|s| {
        f64::from(s[0]) <= bounds[2]
            && f64::from(s[2]) >= bounds[0]
            && f64::from(s[1]) <= bounds[3]
            && f64::from(s[3]) >= bounds[1]
    });
    Some(Place {
        bounds,
        module,
        soft_mask,
        shading,
    })
}
