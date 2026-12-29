//! Whether a page is composited in inks, and in which passes.

use std::ops::RangeInclusive;
use std::sync::Arc;

use exav_unpack::hayro::interpret::color::ink::{FIRST_SPOT, NO_INK, cmyk_to_rgb};
use exav_unpack::hayro::interpret::{InkSurvey, Marks};
use exav_unpack::hayro::syntax::object::dict::keys::{CS, GROUP, ICC_BASED, N};
use exav_unpack::hayro::syntax::object::{Array, Dict, Name, Object, Stream};
use exav_unpack::hayro::syntax::page::Page;
use kurbo::Rect;

/// Which pages with a CMYK group composite in it: all of them, as ISO 32000-2
/// 11.6.3 says, or those painted in inks alone. A page with RGB or Lab colours,
/// or CMYK of a profile of its own, then keeps them, and composites in RGB.
pub(super) const CMYK_ONLY_FOR_INKS: bool = true;

/// Whether the page's transparency group is in DeviceCMYK or in an ICC space
/// of four components.
pub(super) fn cmyk_group(page: &Page<'_>) -> bool {
    let Some(space) = page
        .raw()
        .get::<Dict<'_>>(GROUP)
        .and_then(|group| group.get::<Object<'_>>(CS))
    else {
        return false;
    };
    match space {
        Object::Name(name) => name.as_ref() == b"DeviceCMYK",
        Object::Array(array) => four_components(&array),
        _ => false,
    }
}

fn four_components(array: &Array<'_>) -> bool {
    let mut items = array.flex_iter();
    items
        .next::<Name<'_>>()
        .is_some_and(|name| name.as_ref() == ICC_BASED)
        && items
            .next::<Stream<'_>>()
            .and_then(|profile| profile.dict().get::<u8>(N))
            == Some(4)
}

/// The cells a side of the grid that holds where inks may be.
const CELLS: usize = 32;
/// The most areas a page's ink surfaces are cut into.
const AREAS: usize = 4;

/// Where on a page inks change what is drawn, found as the page is recorded.
/// An overprint matters only where an ink it keeps may be under it, and the
/// space of a group only where something is mixed with what is under it.
pub(super) struct Finder {
    page: Rect,
    /// The inks something may have put in each cell.
    grid: Vec<u64>,
    over: Areas,
    mixed: Areas,
    /// The open groups that are mixed with what is under them.
    groups: Vec<bool>,
    seen_through: usize,
    /// The tiling cells with an overprint among their own marks.
    cells: Vec<u32>,
    /// Recording a scene of its own, and whether something in it overprints.
    inner: u32,
    inner_overprint: bool,
}

impl Finder {
    pub(super) fn new([width, height]: [f32; 2]) -> Self {
        Self {
            page: Rect::new(0.0, 0.0, f64::from(width), f64::from(height)),
            grid: vec![0; CELLS * CELLS],
            over: Areas::default(),
            mixed: Areas::default(),
            groups: Vec::new(),
            seen_through: 0,
            cells: Vec::new(),
            inner: 0,
            inner_overprint: false,
        }
    }

    pub(super) fn open_group(&mut self, see_through: bool) {
        self.groups.push(see_through);
        self.seen_through += usize::from(see_through);
    }

    pub(super) fn close_group(&mut self) {
        if self.groups.pop() == Some(true) {
            self.seen_through -= 1;
        }
    }

    /// What is marked until [`Finder::leave`] is in coordinates of its own.
    pub(super) fn enter(&mut self) -> bool {
        self.inner += 1;
        std::mem::take(&mut self.inner_overprint)
    }

    pub(super) fn leave(&mut self, before: bool, cell: u32) {
        self.inner -= 1;
        if self.inner_overprint {
            self.cells.push(cell);
        }
        self.inner_overprint |= before;
    }

    /// Something drawn within `bounds` of the page. `see_through` says it is
    /// mixed with what is under it, and `cell` is that of a tiling paint.
    pub(super) fn mark(
        &mut self,
        bounds: Rect,
        marks: Marks,
        see_through: bool,
        cell: Option<u32>,
    ) {
        let overprints = marks.named != u64::MAX;
        if self.inner > 0 {
            self.inner_overprint |= overprints;
            return;
        }
        // A hairline along an edge of the box still covers a pixel.
        let bounds = bounds.inflate(0.5, 0.5).intersect(self.page);
        if bounds.width() <= 0.0 || bounds.height() <= 0.0 {
            return;
        }
        if see_through || self.seen_through > 0 {
            self.mixed.add(bounds);
        }
        if cell.is_some_and(|cell| self.cells.contains(&cell)) {
            self.over.add(bounds);
        }
        let side = self.side();
        let (columns, rows) = self.cells(bounds);
        let mut kept: Option<Rect> = None;
        for row in rows {
            for column in columns.clone() {
                let cell = &mut self.grid[row * CELLS + column];
                if overprints && *cell & !marks.named != 0 {
                    let found = Rect::new(
                        column as f64 * side[0],
                        row as f64 * side[1],
                        (column + 1) as f64 * side[0],
                        (row + 1) as f64 * side[1],
                    );
                    kept = Some(kept.map_or(found, |k| k.union(found)));
                }
                *cell |= marks.under;
            }
        }
        if let Some(kept) = kept {
            self.over.add(bounds.intersect(kept));
        }
    }

    /// The cells that `area` meets, as columns and rows.
    fn cells(&self, area: Rect) -> (RangeInclusive<usize>, RangeInclusive<usize>) {
        let side = self.side();
        let at = |v: f64, side: f64| ((v / side) as usize).min(CELLS - 1);
        (
            at(area.x0, side[0])..=at(area.x1, side[0]),
            at(area.y0, side[1])..=at(area.y1, side[1]),
        )
    }

    fn side(&self) -> [f64; 2] {
        [self.page.width(), self.page.height()].map(|v| v.max(1.0) / CELLS as f64)
    }

    /// The inks that may be somewhere in `area`.
    pub(super) fn inks_in(&self, area: Rect) -> u64 {
        let (columns, rows) = self.cells(area);
        rows.flat_map(|row| columns.clone().map(move |column| row * CELLS + column))
            .fold(0, |found, cell| found | self.grid[cell])
    }

    /// The areas to be drawn in inks, none when the page draws the same
    /// without them, and whether something in them composites in CMYK: else
    /// only what overprint changes is shown through the inks. `cmyk` says the
    /// page's group is in inks.
    pub(super) fn areas(&self, cmyk: bool) -> (Vec<Rect>, bool) {
        let mut areas = self.over.clone();
        let mixed = cmyk && !self.mixed.0.is_empty();
        if mixed {
            for &area in &self.mixed.0 {
                areas.add(area);
            }
        }
        (areas.0, mixed)
    }
}

/// A few rectangles that do not overlap.
#[derive(Clone, Default)]
struct Areas(Vec<Rect>);

impl Areas {
    fn add(&mut self, mut area: Rect) {
        let holds = |a: &Rect, b: &Rect| a.union(*b) == *a;
        if self.0.iter().any(|held| holds(held, &area)) {
            return;
        }
        loop {
            let meets = |held: &Rect| {
                let over = held.intersect(area);
                over.width() > 0.0 && over.height() > 0.0
            };
            if let Some(at) = self.0.iter().position(meets) {
                area = area.union(self.0.swap_remove(at));
            } else if self.0.len() >= AREAS {
                // Into the one that grows least.
                let grows = |held: &Rect| held.union(area).area() - held.area() - area.area();
                let Some(at) = (0..self.0.len())
                    .min_by(|&a, &b| grows(&self.0[a]).total_cmp(&grows(&self.0[b])))
                else {
                    break;
                };
                area = area.union(self.0.swap_remove(at));
            } else {
                break;
            }
        }
        self.0.push(area);
    }
}

/// The pixels converted to colours at a time.
const RUN: usize = 4096;

/// Puts the passes of a page together into `out`, premultiplied RGBA of the
/// size of each pass. A pass holds 1 - tint of three inks, premultiplied by
/// the page's alpha; C, M, Y and K go through the profile of DeviceCMYK, and
/// each spot ink darkens the result by what it looks like alone.
pub(crate) fn compose(passes: &[([u8; 3], &[u8])], spots: &[Arc<[[u8; 3]; 256]>], out: &mut [u8]) {
    // The pass and channel holding each ink.
    let mut held = vec![None; usize::from(FIRST_SPOT) + spots.len()];
    for (pass, (inks, _)) in passes.iter().enumerate() {
        for (channel, &ink) in inks.iter().enumerate() {
            if let Some(slot) = held.get_mut(usize::from(ink)) {
                *slot = Some((pass, channel));
            }
        }
    }
    let tint = |ink: usize, pixel: usize, alpha: u8| -> u8 {
        let Some((pass, channel)) = held[ink] else {
            return 0;
        };
        let Some(rgba) = passes[pass].1.get(pixel * 4..pixel * 4 + 4) else {
            return 0;
        };
        match rgba[3] {
            0 => 0,
            own => {
                let value = (u32::from(rgba[channel]) * 255 + u32::from(alpha) / 2)
                    / u32::from(own.max(rgba[channel]));
                255 - value.min(255) as u8
            }
        }
    };
    let mut cmyk = vec![0; RUN * 4];
    let mut rgb = vec![0; RUN * 3];
    let mut alphas = vec![0; RUN];
    for (run, pixels) in out.chunks_mut(RUN * 4).enumerate() {
        let start = run * RUN;
        let count = pixels.len() / 4;
        for i in 0..count {
            let at = start + i;
            alphas[i] = passes
                .iter()
                .filter_map(|(_, data)| data.get(at * 4 + 3).copied())
                .max()
                .unwrap_or(0);
            for ink in 0..4 {
                cmyk[i * 4 + ink] = tint(ink, at, alphas[i]);
            }
        }
        if !cmyk_to_rgb(&cmyk[..count * 4], &mut rgb[..count * 3]) {
            rgb.fill(0);
        }
        for (i, pixel) in pixels.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let alpha = alphas[i];
            let mut colour = [rgb[i * 3], rgb[i * 3 + 1], rgb[i * 3 + 2]].map(u32::from);
            for (spot, appearance) in spots.iter().enumerate() {
                let tint = tint(usize::from(FIRST_SPOT) + spot, start + i, alpha);
                if tint == 0 {
                    continue;
                }
                let (paper, inked) = (appearance[0], appearance[usize::from(tint)]);
                for channel in 0..3 {
                    let paper = u32::from(paper[channel]).max(1);
                    colour[channel] = ((colour[channel] * u32::from(inked[channel]) + paper / 2)
                        / paper)
                        .min(255);
                }
            }
            for channel in 0..3 {
                pixel[channel] = ((colour[channel] * u32::from(alpha) + 127) / 255) as u8;
            }
            pixel[3] = alpha;
        }
    }
}

/// Whether a pass has anything to say about an area that may hold the inks
/// `inks`. A process ink may be made by a blend mode; a spot ink only painted.
pub(crate) fn painted_in(pass: [u8; 3], inks: u64) -> bool {
    pass.iter()
        .any(|&ink| ink != NO_INK && (ink < FIRST_SPOT || inks & (1 << ink) != 0))
}

/// The inks of each pass, `spots` being the number of spot inks kept apart.
///
/// Inks that some operation keeps and another does not are put in different
/// passes, so that each operation is one thing in a pass. Cyan, magenta and
/// yellow share one for the modes that are not separable; black and the spots
/// have their own.
pub(super) fn plan(survey: &InkSurvey, spots: usize) -> Vec<[u8; 3]> {
    let inks = FIRST_SPOT + spots as u8;
    let treated = |ink: u8| -> Vec<bool> {
        survey
            .overprinted
            .iter()
            .map(|mask| mask & (1 << ink) != 0)
            .collect()
    };
    let mut groups: Vec<(u8, Vec<bool>, Vec<u8>)> = Vec::new();
    for ink in 0..inks {
        // Cyan to yellow, black, the spots.
        let class = match ink {
            0..3 => 0,
            3 => 1,
            _ => 2,
        };
        let like = treated(ink);
        match groups
            .iter_mut()
            .find(|(c, l, held)| *c == class && *l == like && held.len() < 3)
        {
            Some((_, _, held)) => held.push(ink),
            None => groups.push((class, like, vec![ink])),
        }
    }
    groups
        .into_iter()
        .map(|(_, _, held)| std::array::from_fn(|i| held.get(i).copied().unwrap_or(NO_INK)))
        .collect()
}
