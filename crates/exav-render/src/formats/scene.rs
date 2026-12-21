//! A [`Scene`] (exav-unpack's description of what a page paints) drawn as grey
//! pixels: each shape filled in painting order under its clip, a pixel taken
//! when its centre is inside, no antialiasing. A window of the scene is drawn
//! at the scale the caller picks; the pixels are one byte each, 255 white.

use std::ops::Range;
use std::rc::Rc;
use std::time::Instant;

use exav_unpack::{FillRule, Scene};

/// Why a drawing stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    /// The pixels, or the clips held while they are drawn, do not fit the
    /// bytes the caller allows.
    Memory,
    /// The deadline came.
    Deadline,
}

/// A window of a scene: its top left corner, in the scene's units, and the
/// pixels it is drawn in.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frame {
    pub x: f64,
    pub y: f64,
    /// Pixels to a unit of the scene.
    pub scale: f64,
    pub width: usize,
    pub height: usize,
}

impl Frame {
    /// The pixels whose centre is in `b` (`[x0, y0, x1, y1]`, scene units),
    /// within the window: `[x0, y0, x1, y1]`, the end excluded.
    fn pixels_of(&self, b: [f64; 4]) -> [i32; 4] {
        let cover = |lo: f64, hi: f64, origin: f64, size: usize| {
            let a = ((lo - origin) * self.scale - 0.5).ceil();
            let z = ((hi - origin) * self.scale - 0.5).ceil();
            let size = size as f64;
            (a.clamp(0.0, size) as i32, z.clamp(0.0, size) as i32)
        };
        let (x0, x1) = cover(b[0], b[2], self.x, self.width);
        let (y0, y1) = cover(b[1], b[3], self.y, self.height);
        [x0, y0, x1, y1]
    }

    fn window(&self) -> [i32; 4] {
        [0, 0, self.width as i32, self.height as i32]
    }
}

/// The bounds of each shape and clip of a scene, found once for the windows
/// drawn from it.
pub struct Index {
    fills: Vec<[f32; 4]>,
    clips: Vec<[f32; 4]>,
}

impl Index {
    pub fn new(scene: &Scene) -> Self {
        let bounds = |contours: Range<u32>| {
            let mut b = [f32::MAX, f32::MAX, f32::MIN, f32::MIN];
            for c in scene.contours(contours) {
                for p in c {
                    b = [
                        b[0].min(p[0]),
                        b[1].min(p[1]),
                        b[2].max(p[0]),
                        b[3].max(p[1]),
                    ];
                }
            }
            b
        };
        Index {
            fills: scene
                .fills
                .iter()
                .map(|f| bounds(f.contours.clone()))
                .collect(),
            clips: scene
                .clips
                .iter()
                .map(|c| bounds(c.contours.clone()))
                .collect(),
        }
    }

    /// The bounds of fill `i`.
    pub fn fill(&self, i: usize) -> [f32; 4] {
        self.fills[i]
    }
}

/// Work done, and the deadline checked as it grows.
struct Work {
    deadline: Option<Instant>,
    done: u64,
    next_check: u64,
    /// What the edges of one shape may take, in bytes.
    room: u64,
}

impl Work {
    fn new(deadline: Option<Instant>, room: u64) -> Self {
        Work {
            deadline,
            done: 0,
            next_check: 0,
            room,
        }
    }

    fn tick(&mut self, n: u64) -> Result<(), Halt> {
        self.done = self.done.saturating_add(n);
        if self.done >= self.next_check {
            self.next_check = self.done.saturating_add(4096);
            if self.deadline.is_some_and(|d| Instant::now() >= d) {
                return Err(Halt::Deadline);
            }
        }
        Ok(())
    }
}

/// What a clip, with the ones it was made under, leaves of the window: the
/// pixels of `rect` that `mask` (one byte a pixel over `rect`, 0 outside)
/// keeps.
struct Effective {
    rect: [i32; 4],
    mask: Option<Vec<u8>>,
}

impl Effective {
    fn bytes(&self) -> usize {
        self.mask.as_ref().map_or(0, Vec::len)
    }
}

/// The clips of the last fills, which the next ones are mostly under too.
const CLIPS_KEPT: usize = 4;

struct Clips {
    kept: Vec<(u32, Rc<Effective>)>,
}

/// Draws `frame` of `scene`: its pixels, row by row, 255 where nothing is
/// painted. Holds at most `max_bytes` (the pixels and the clips).
pub fn draw(
    scene: &Scene,
    index: &Index,
    frame: &Frame,
    max_bytes: u64,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, Halt> {
    let n = frame.width.checked_mul(frame.height).ok_or(Halt::Memory)?;
    if n as u64 > max_bytes {
        return Err(Halt::Memory);
    }
    let mut pixels = Vec::new();
    pixels.try_reserve_exact(n).map_err(|_| Halt::Memory)?;
    pixels.resize(n, 255u8);
    let room = max_bytes - n as u64;
    let mut work = Work::new(deadline, room);
    let mut clips = Clips { kept: Vec::new() };
    let whole = Rc::new(Effective {
        rect: frame.window(),
        mask: None,
    });
    for (i, fill) in scene.fills.iter().enumerate() {
        work.tick(1)?;
        let b = index.fills[i];
        let within = frame.pixels_of(b.map(f64::from));
        let effective = match fill.clip {
            Some(c) => clips.get(scene, index, frame, c, room, &mut work)?,
            None => whole.clone(),
        };
        let window = intersect(within, effective.rect);
        if window[0] >= window[2] || window[1] >= window[3] {
            continue;
        }
        let grey = fill.grey;
        let width = frame.width;
        scan(
            scene,
            fill.contours.clone(),
            frame,
            fill.rule,
            window,
            &mut work,
            &mut |y, x0, x1| {
                let row = &mut pixels[y as usize * width..][..width];
                match &effective.mask {
                    None => row[x0 as usize..x1 as usize].fill(grey),
                    Some(mask) => {
                        let r = effective.rect;
                        let at = (y - r[1]) as usize * (r[2] - r[0]) as usize;
                        for x in x0..x1 {
                            if mask[at + (x - r[0]) as usize] != 0 {
                                row[x as usize] = grey;
                            }
                        }
                    }
                }
            },
        )?;
    }
    Ok(pixels)
}

fn intersect(a: [i32; 4], b: [i32; 4]) -> [i32; 4] {
    [
        a[0].max(b[0]),
        a[1].max(b[1]),
        a[2].min(b[2]),
        a[3].min(b[3]),
    ]
}

impl Clips {
    fn get(
        &mut self,
        scene: &Scene,
        index: &Index,
        frame: &Frame,
        clip: u32,
        room: u64,
        work: &mut Work,
    ) -> Result<Rc<Effective>, Halt> {
        if let Some((_, e)) = self.kept.iter().find(|(c, _)| *c == clip) {
            return Ok(e.clone());
        }
        let effective = Rc::new(effective(scene, index, frame, clip, room, work)?);
        let held: usize = self.kept.iter().map(|(_, e)| e.bytes()).sum();
        if held as u64 + effective.bytes() as u64 > room {
            self.kept.clear();
        }
        if self.kept.len() == CLIPS_KEPT {
            self.kept.remove(0);
        }
        self.kept.push((clip, effective.clone()));
        Ok(effective)
    }
}

/// The clip `last` with the ones it was made under, root first.
fn effective(
    scene: &Scene,
    index: &Index,
    frame: &Frame,
    last: u32,
    room: u64,
    work: &mut Work,
) -> Result<Effective, Halt> {
    let mut chain = Vec::new();
    let mut at = Some(last);
    while let Some(c) = at {
        work.tick(1)?;
        chain.push(c);
        at = scene.clips.get(c as usize).and_then(|c| c.parent);
    }
    let mut now = Effective {
        rect: frame.window(),
        mask: None,
    };
    for &c in chain.iter().rev() {
        let Some(clip) = scene.clips.get(c as usize) else {
            continue;
        };
        let b = index.clips[c as usize].map(f64::from);
        if let Some(r) = as_rect(scene, clip.contours.clone()) {
            let rect = intersect(now.rect, frame.pixels_of(r.map(f64::from)));
            crop(&mut now, rect);
            continue;
        }
        let rect = intersect(now.rect, frame.pixels_of(b));
        crop(&mut now, rect);
        let (w, h) = (rect[2] - rect[0], rect[3] - rect[1]);
        if w <= 0 || h <= 0 {
            continue;
        }
        let size = w as usize * h as usize;
        if size as u64 > room {
            return Err(Halt::Memory);
        }
        let mut mask = Vec::new();
        mask.try_reserve_exact(size).map_err(|_| Halt::Memory)?;
        mask.resize(size, 0u8);
        scan(
            scene,
            clip.contours.clone(),
            frame,
            clip.rule,
            rect,
            work,
            &mut |y, x0, x1| {
                let at = (y - rect[1]) as usize * w as usize;
                mask[at + (x0 - rect[0]) as usize..at + (x1 - rect[0]) as usize].fill(255);
            },
        )?;
        if let Some(old) = now.mask.take() {
            for (m, o) in mask.iter_mut().zip(&old) {
                *m &= *o;
            }
        }
        now.mask = Some(mask);
    }
    Ok(now)
}

/// Narrows the effective clip to `rect`, keeping the mask of what is left.
fn crop(now: &mut Effective, rect: [i32; 4]) {
    let old = now.rect;
    if rect == old {
        return;
    }
    let (w, h) = (rect[2] - rect[0], rect[3] - rect[1]);
    if let Some(mask) = now.mask.take() {
        let mut cut = Vec::new();
        if w > 0 && h > 0 {
            let stride = (old[2] - old[0]) as usize;
            for y in rect[1]..rect[3] {
                let at = (y - old[1]) as usize * stride + (rect[0] - old[0]) as usize;
                cut.extend_from_slice(&mask[at..at + w as usize]);
            }
        }
        now.mask = Some(cut);
    }
    now.rect = [rect[0], rect[1], rect[0].max(rect[2]), rect[1].max(rect[3])];
}

/// The bounds of a clip that is one axis-parallel rectangle.
fn as_rect(scene: &Scene, contours: Range<u32>) -> Option<[f32; 4]> {
    if contours.len() != 1 {
        return None;
    }
    let c = scene.contour(contours.start);
    let [a, b, c2, d] = <[[f32; 2]; 4]>::try_from(c).ok()?;
    let same = |p: f32, q: f32| (p - q).abs() <= 1e-4 * p.abs().max(q.abs()).max(1.0);
    let horizontal_first =
        same(a[1], b[1]) && same(b[0], c2[0]) && same(c2[1], d[1]) && same(d[0], a[0]);
    let vertical_first =
        same(a[0], b[0]) && same(b[1], c2[1]) && same(c2[0], d[0]) && same(d[1], a[1]);
    if !(horizontal_first || vertical_first) {
        return None;
    }
    let xs = [a[0], b[0], c2[0], d[0]];
    let ys = [a[1], b[1], c2[1], d[1]];
    let min = |v: [f32; 4]| v.into_iter().fold(f32::MAX, f32::min);
    let max = |v: [f32; 4]| v.into_iter().fold(f32::MIN, f32::max);
    Some([min(xs), min(ys), max(xs), max(ys)])
}

/// One side of a shape that crosses the rows between `first` and `last`.
struct Edge {
    first: i32,
    last: i32,
    /// Where it is at the row's centre `first + 0.5`.
    x: f64,
    slope: f64,
    /// 1 going down, -1 going up.
    winding: i32,
}

/// Calls `emit(y, x0, x1)` for each run of pixels of `window` that the
/// contours cover under `rule`, row by row from the top.
fn scan(
    scene: &Scene,
    contours: Range<u32>,
    frame: &Frame,
    rule: FillRule,
    window: [i32; 4],
    work: &mut Work,
    emit: &mut dyn FnMut(i32, i32, i32),
) -> Result<(), Halt> {
    let mut edges: Vec<Edge> = Vec::new();
    for contour in scene.contours(contours) {
        work.tick(contour.len() as u64)?;
        if contour
            .iter()
            .any(|p| !p[0].is_finite() || !p[1].is_finite())
        {
            continue;
        }
        let at = |p: [f32; 2]| {
            (
                (f64::from(p[0]) - frame.x) * frame.scale,
                (f64::from(p[1]) - frame.y) * frame.scale,
            )
        };
        for (i, &p) in contour.iter().enumerate() {
            let q = contour[(i + 1) % contour.len()];
            let (a, b) = (at(p), at(q));
            if a.1 == b.1 {
                continue;
            }
            let (top, bottom, winding) = if a.1 < b.1 { (a, b, 1) } else { (b, a, -1) };
            let first = ((top.1 - 0.5).ceil().max(f64::from(window[1]))) as i32;
            let last = ((bottom.1 - 0.5).ceil().min(f64::from(window[3]))) as i32;
            if first >= last {
                continue;
            }
            let slope = (bottom.0 - top.0) / (bottom.1 - top.1);
            if (edges.len() as u64 + 1).saturating_mul(size_of::<Edge>() as u64) > work.room {
                return Err(Halt::Memory);
            }
            edges.push(Edge {
                first,
                last,
                x: top.0 + (f64::from(first) + 0.5 - top.1) * slope,
                slope,
                winding,
            });
        }
    }
    edges.sort_unstable_by_key(|e| e.first);
    let (mut next, mut active) = (0, Vec::<usize>::new());
    let mut crossings: Vec<(f64, i32)> = Vec::new();
    let Some(mut y) = edges.first().map(|e| e.first) else {
        return Ok(());
    };
    loop {
        while next < edges.len() && edges[next].first <= y {
            active.push(next);
            next += 1;
        }
        active.retain(|&i| edges[i].last > y);
        if active.is_empty() {
            match edges.get(next) {
                Some(e) => {
                    y = e.first;
                    continue;
                }
                None => return Ok(()),
            }
        }
        work.tick(active.len() as u64 + 1)?;
        crossings.clear();
        crossings.extend(active.iter().map(|&i| {
            let e = &edges[i];
            (e.x + f64::from(y - e.first) * e.slope, e.winding)
        }));
        crossings.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        let (mut wound, mut start) = (0, 0.0);
        for &(x, winding) in &crossings {
            let was = inside(wound, rule);
            wound += if rule == FillRule::NonZero {
                winding
            } else {
                1
            };
            match (was, inside(wound, rule)) {
                (false, true) => start = x,
                (true, false) => {
                    let (x0, x1) = (
                        (start - 0.5).ceil().max(f64::from(window[0])),
                        (x - 0.5).ceil().min(f64::from(window[2])),
                    );
                    if x0 < x1 {
                        emit(y, x0 as i32, x1 as i32);
                    }
                }
                _ => {}
            }
        }
        y += 1;
    }
}

fn inside(wound: i32, rule: FillRule) -> bool {
    match rule {
        FillRule::NonZero => wound != 0,
        FillRule::EvenOdd => wound % 2 != 0,
    }
}
