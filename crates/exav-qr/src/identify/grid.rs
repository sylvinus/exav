// Vendored from rqrr 0.11.0 (https://github.com/WanzenBug/rqrr), src/identify/grid.rs,
// a port of quirc. License: (MIT OR Apache-2.0) AND ISC, see LICENSE-*.
// Copyright 2019 Moritz Wanzenböck; quirc: copyright 2010-2012 Daniel Beer.
// Changed: the loops count their steps in the image's meter and end when it
// stops the search; clippy and rustfmt fixes.

use std::{cmp, mem};

use crate::{
    BitGrid, CapStone, Point, geometry,
    identify::match_capstones::CapStoneGroup,
    prepare::PreparedImage,
    prepare::{AreaFiller, ColoredRegion, ImageBuffer, PixelColor, Row},
    version_db::VERSION_DATA_BASE,
};

/// Steps of work counted for the trial of a group of capstones, besides the
/// steps of its timing scan and alignment search: the fitness of a grid is
/// read a few dozen times, a few thousand pixels each.
const GROUP_WORK: u64 = 1 << 14;

/// Location of a skewed square in an image
///
/// A skewed square formed by 3 [CapStones](struct.CapStone.html) and possibly
/// an alignment pattern located in the 4th corner. This can be converted into a
/// normal [Grid](trait.Grid.html) that can be decoded.
#[derive(Debug, Clone)]
pub struct SkewedGridLocation {
    pub grid_size: usize,
    pub c: geometry::Perspective,
}

impl SkewedGridLocation {
    /// Create a SkewedGridLocation from corners
    ///
    /// Given 3 corners of a grid, this tries to match the expected features of
    /// a QR code such that the SkewedGridLocation maps onto those features.
    ///
    /// For all grids this includes searching for timing patterns between
    /// capstones to determine the grid size.
    ///
    /// For bigger grids this includes searching for an alignment pattern in the
    /// 4 corner.
    ///
    /// If no sufficient match could be produces, return `None` instead. It
    /// also returns `None` when the image's meter stops the search, and a
    /// `Some` returned as it stops is not to be relied on.
    pub fn from_group<S>(img: &mut PreparedImage<S>, mut group: CapStoneGroup) -> Option<Self>
    where
        S: ImageBuffer,
    {
        if !img.meter.charge(GROUP_WORK) {
            return None;
        }
        /* Construct the hypotenuse line from A to C. B should be to
         * the left of this line.
         */
        let h0 = group.0.center;
        // Differences of coordinates, in `i64`: two `i32` have no difference
        // of their own type, and the products below go in `i128`.
        let mut hd = (
            i64::from(group.2.center.x) - i64::from(group.0.center.x),
            i64::from(group.2.center.y) - i64::from(group.0.center.y),
        );

        /* Make sure A-B-C is clockwise */
        let side = (i128::from(group.1.center.x) - i128::from(h0.x)) * i128::from(-hd.1)
            + (i128::from(group.1.center.y) - i128::from(h0.y)) * i128::from(hd.0);
        if side > 0 {
            mem::swap(&mut group.0, &mut group.2);
            hd = (-hd.0, -hd.1);
        }

        /* Rotate each capstone so that corner 0 is top-left with respect
         * to the grid. A capstone whose corners make no perspective in the
         * new order is no capstone of a grid.
         */
        rotate_capstone(&mut group.0, &h0, hd)?;
        rotate_capstone(&mut group.1, &h0, hd)?;
        rotate_capstone(&mut group.2, &h0, hd)?;

        /* Check the timing pattern. This doesn't require a perspective
         * transform.
         */
        let grid_size = measure_timing_pattern(img, &group);
        if img.meter.is_stopped() || grid_size == 0 {
            return None;
        }

        /* Make an estimate based for the alignment pattern based on extending
         * lines from capstones A and C.
         */

        let mut align = geometry::line_intersect(
            &group.0.corners[0],
            &group.0.corners[1],
            &group.2.corners[0],
            &group.2.corners[3],
        )?;

        /* On V2+ grids, we should use the alignment pattern. */
        if grid_size > 21 {
            /* Try to find the actual location of the alignment pattern. */
            align = find_alignment_pattern(img, align, &group.0, &group.2)?;
            let score =
                i128::from(-hd.1) * i128::from(align.x) + i128::from(hd.0) * i128::from(align.y);
            let finder = LeftMostFinder {
                line_p: hd,
                best: align,
                score,
            };
            let found = img.repaint_and_apply(
                (align.x as usize, align.y as usize),
                PixelColor::Alignment,
                finder,
            );
            align = found.best;
        }

        if version_from_grid_size(grid_size) >= VERSION_DATA_BASE.len() {
            return None;
        }

        let c = setup_perspective(img, &group, align, grid_size)?;

        Some(SkewedGridLocation { grid_size, c })
    }

    /// Convert into a grid referencing the underlying image as source
    pub fn into_grid_image<'a, S>(self, img: &'a PreparedImage<S>) -> RefGridImage<'a, S> {
        RefGridImage { grid: self, img }
    }
}

/// Get the version for a given grid size.
///
/// The returned version can be used to fetch the VersionInfo for the given grid
/// size.
fn version_from_grid_size(grid_size: usize) -> usize {
    grid_size.saturating_sub(17) / 4
}

/// A Grid that references a bigger image
///
/// Given a grid location and an image, implement the [Grid
/// trait](trait.Grid.html) so that it may be decoded by
/// [decode](fn.decode.html)
pub struct RefGridImage<'a, S> {
    grid: SkewedGridLocation,
    img: &'a PreparedImage<S>,
}

impl<S> BitGrid for RefGridImage<'_, S>
where
    S: ImageBuffer,
{
    fn size(&self) -> usize {
        self.grid.grid_size
    }

    fn bit(&self, y: usize, x: usize) -> bool {
        let p = self.grid.c.map(x as f64 + 0.5, y as f64 + 0.5);
        PixelColor::White != self.img.get_pixel_at_point(p)
    }
}

fn setup_perspective<S>(
    img: &PreparedImage<S>,
    caps: &CapStoneGroup,
    align: Point,
    grid_size: usize,
) -> Option<geometry::Perspective>
where
    S: ImageBuffer,
{
    let initial = geometry::Perspective::create(
        &[
            caps.1.corners[0],
            caps.2.corners[0],
            align,
            caps.0.corners[0],
        ],
        (grid_size - 7) as f64,
        (grid_size - 7) as f64,
    )?;

    Some(jiggle_perspective(img, initial, grid_size))
}

/// `None` when the corners, in their new order, make no perspective.
fn rotate_capstone(cap: &mut CapStone, h0: &Point, hd: (i64, i64)) -> Option<()> {
    let (best_idx, _) = cap.corners.iter().enumerate().min_by_key(|(_, a)| {
        (i128::from(a.x) - i128::from(h0.x)) * i128::from(-hd.1)
            + (i128::from(a.y) - i128::from(h0.y)) * i128::from(hd.0)
    })?;

    /* Rotate the capstone */
    cap.corners.rotate_left(best_idx);
    cap.c = geometry::Perspective::create(&cap.corners, 7.0, 7.0)?;
    Some(())
}

//* Try the measure the timing pattern for a given QR code. This does
// * not require the global perspective to have been set up, but it
// * does require that the capstone corners have been set to their
// * canonical rotation.
// *
// * For each capstone, we find a point in the middle of the ring band
// * which is nearest the centre of the code. Using these points, we do
// * a horizontal and a vertical timing scan.
// */
fn measure_timing_pattern<S>(img: &PreparedImage<S>, caps: &CapStoneGroup) -> usize
where
    S: ImageBuffer,
{
    const US: [f64; 3] = [6.5f64, 6.5f64, 0.5f64];
    const VS: [f64; 3] = [0.5f64, 6.5f64, 6.5f64];
    let tpet0 = caps.0.c.map(US[0], VS[0]);
    let tpet1 = caps.1.c.map(US[1], VS[1]);
    let tpet2 = caps.2.c.map(US[2], VS[2]);

    let hscan = timing_scan(img, &tpet1, &tpet2);
    let vscan = timing_scan(img, &tpet1, &tpet0);

    let scan = cmp::max(hscan, vscan);
    // A scan the search stopped has counted nothing to rely on.
    if img.meter.is_stopped() {
        return 0;
    }

    /* Choose the nearest allowable grid size. No color change along either
     * line is no timing pattern. */
    if scan < 1 {
        return 0;
    }
    let size = scan + 13;
    let ver = (size as f64 - 15.0).floor() as usize / 4;
    ver * 4 + 17
}

fn timing_scan<S>(img: &PreparedImage<S>, p0: &Point, p1: &Point) -> usize
where
    S: ImageBuffer,
{
    let mut count = 0;
    let mut previous = None;
    for p in geometry::BresenhamScan::new(p0, p1) {
        if !img.meter.charge(1) {
            break;
        }
        let pixel = img.get_pixel_at_point(p);
        if let Some(previous) = previous
            && previous != pixel
        {
            count += 1;
        }
        previous = Some(pixel);
    }

    count
}

fn find_alignment_pattern<S>(
    img: &mut PreparedImage<S>,
    mut align_seed: Point,
    c0: &CapStone,
    c2: &CapStone,
) -> Option<Point>
where
    S: ImageBuffer,
{
    /* Guess another two corners of the alignment pattern so that we
     * can estimate its size.
     */
    let (u, v) = c0.c.unmap(&align_seed);
    let a = c0.c.map(u, v + 1.0);
    let (u, v) = c2.c.unmap(&align_seed);
    let c = c2.c.map(u + 1.0, v);
    let (seed_x, seed_y) = (i128::from(align_seed.x), i128::from(align_seed.y));
    let area = (i128::from(a.x) - seed_x) * -(i128::from(c.y) - seed_y)
        + (i128::from(a.y) - seed_y) * (i128::from(c.x) - seed_x);
    let size_estimate = usize::try_from(area.unsigned_abs()).unwrap_or(usize::MAX);

    /* Spiral outwards from the estimate point until we find something
     * roughly the right size. Don't look too far from the estimate
     * point.
     */
    let mut dir = 0;
    let mut step_size: usize = 1;

    while step_size.saturating_mul(step_size) < size_estimate.saturating_mul(100) {
        const DX_MAP: [i32; 4] = [1, 0, -1, 0];
        const DY_MAP: [i32; 4] = [0, -1, 0, 1];
        for _pass in 0..step_size {
            if !img.meter.charge(1) {
                return None;
            }
            let x = align_seed.x as usize;
            let y = align_seed.y as usize;

            // Alignment pattern should not be white
            if x < img.width() && y < img.height() && PixelColor::White != img.get_pixel_at(x, y) {
                let region = img.get_region((x, y));
                let count = match region {
                    ColoredRegion::Unclaimed { pixel_count, .. } => pixel_count,
                    _ => continue,
                };

                // Matches expected size of alignment pattern
                if count >= size_estimate / 2 && count <= size_estimate.saturating_mul(2) {
                    return Some(align_seed);
                }
            }

            align_seed.x = align_seed.x.saturating_add(DX_MAP[dir]);
            align_seed.y = align_seed.y.saturating_add(DY_MAP[dir]);
        }

        // Cycle directions
        dir = (dir + 1) % 4;
        if dir & 1 == 0 {
            step_size += 1
        }
    }
    None
}

struct LeftMostFinder {
    line_p: (i64, i64),
    best: Point,
    score: i128,
}

impl AreaFiller for LeftMostFinder {
    fn update(&mut self, row: Row) {
        let (px, py) = (i128::from(self.line_p.0), i128::from(self.line_p.1));
        let left_d = -py * (row.left as i128) + px * row.y as i128;
        let right_d = -py * (row.right as i128) + px * row.y as i128;

        if left_d < self.score {
            self.score = left_d;
            self.best.x = row.left as i32;
            self.best.y = row.y as i32;
        }

        if right_d < self.score {
            self.score = right_d;
            self.best.x = row.right as i32;
            self.best.y = row.y as i32;
        }
    }
}

fn jiggle_perspective<S>(
    img: &PreparedImage<S>,
    mut perspective: geometry::Perspective,
    grid_size: usize,
) -> geometry::Perspective
where
    S: ImageBuffer,
{
    let mut best = fitness_all(img, &perspective, grid_size);
    let mut adjustments: [f64; 8] = [
        perspective.0[0] * 0.02f64,
        perspective.0[1] * 0.02f64,
        perspective.0[2] * 0.02f64,
        perspective.0[3] * 0.02f64,
        perspective.0[4] * 0.02f64,
        perspective.0[5] * 0.02f64,
        perspective.0[6] * 0.02f64,
        perspective.0[7] * 0.02f64,
    ];

    for _pass in 0..5 {
        for i in 0..16 {
            if !img.meter.charge((grid_size * grid_size) as u64) {
                return perspective;
            }
            let j = i >> 1;
            let old = perspective.0[j];
            let step = adjustments[j];

            let new = if i & 1 != 0 { old + step } else { old - step };

            perspective.0[j] = new;
            let test = fitness_all(img, &perspective, grid_size);
            if test > best {
                best = test
            } else {
                perspective.0[j] = old
            }
        }

        #[allow(clippy::needless_range_loop)]
        for i in 0..8 {
            adjustments[i] *= 0.5f64;
        }
    }
    perspective
}
/* Compute a fitness score for the currently configured perspective
 * transform, using the features we expect to find by scanning the
 * grid.
 */
fn fitness_all<S>(
    img: &PreparedImage<S>,
    perspective: &geometry::Perspective,
    grid_size: usize,
) -> i32
where
    S: ImageBuffer,
{
    let version = version_from_grid_size(grid_size);
    let info = &VERSION_DATA_BASE[version];
    let mut score = 0;

    /* Check the timing pattern */
    for i in 0..(grid_size as i32 - 14) {
        let expect = if 0 != i & 1 { 1 } else { -1 };
        score += fitness_cell(img, perspective, i + 7, 6) * expect;
        score += fitness_cell(img, perspective, 6, i + 7) * expect;
    }

    /* Check capstones */
    score += fitness_capstone(img, perspective, 0, 0);
    score += fitness_capstone(img, perspective, grid_size as i32 - 7, 0);
    score += fitness_capstone(img, perspective, 0, grid_size as i32 - 7);

    /* Check alignment patterns */
    let mut ap_count = 0;
    while ap_count < 7 && info.apat[ap_count] != 0 {
        ap_count += 1
    }
    for &a in info.apat.iter().take(ap_count.saturating_sub(1)).skip(1) {
        score += fitness_apat(img, perspective, 6, a as i32);
        score += fitness_apat(img, perspective, a as i32, 6);
    }
    for i in 1..ap_count {
        for j in 1..ap_count {
            score += fitness_apat(img, perspective, info.apat[i] as i32, info.apat[j] as i32);
        }
    }
    score
}

fn fitness_apat<S>(
    img: &PreparedImage<S>,
    perspective: &geometry::Perspective,
    cx: i32,
    cy: i32,
) -> i32
where
    S: ImageBuffer,
{
    fitness_cell(img, perspective, cx, cy) - fitness_ring(img, perspective, cx, cy, 1)
        + fitness_ring(img, perspective, cx, cy, 2)
}

fn fitness_ring<S>(
    img: &PreparedImage<S>,
    perspective: &geometry::Perspective,
    cx: i32,
    cy: i32,
    radius: i32,
) -> i32
where
    S: ImageBuffer,
{
    let mut score = 0;
    for i in 0..(radius * 2) {
        score += fitness_cell(img, perspective, cx - radius + i, cy - radius);
        score += fitness_cell(img, perspective, cx - radius, cy + radius - i);
        score += fitness_cell(img, perspective, cx + radius, cy - radius + i);
        score += fitness_cell(img, perspective, cx + radius - i, cy + radius);
    }
    score
}

fn fitness_cell<S>(
    img: &PreparedImage<S>,
    perspective: &geometry::Perspective,
    x: i32,
    y: i32,
) -> i32
where
    S: ImageBuffer,
{
    const OFFSETS: [f64; 3] = [0.3f64, 0.5f64, 0.7f64];
    let mut score = 0;
    #[allow(clippy::needless_range_loop)]
    for v in 0..3 {
        for u in 0..3 {
            let p = perspective.map(x as f64 + OFFSETS[u], y as f64 + OFFSETS[v]);
            if !(p.y < 0 || p.y as usize >= img.height() || p.x < 0 || p.x as usize >= img.width())
            {
                if PixelColor::White != img.get_pixel_at_point(p) {
                    score += 1
                } else {
                    score -= 1
                }
            }
        }
    }
    score
}

fn fitness_capstone<S>(
    img: &PreparedImage<S>,
    perspective: &geometry::Perspective,
    x: i32,
    y: i32,
) -> i32
where
    S: ImageBuffer,
{
    fitness_cell(img, perspective, x + 3, y + 3) + fitness_ring(img, perspective, x + 3, y + 3, 1)
        - fitness_ring(img, perspective, x + 3, y + 3, 2)
        + fitness_ring(img, perspective, x + 3, y + 3, 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A capstone at `at` whose perspective is the identity.
    fn capstone(at: Point, corners: [Point; 4]) -> CapStone {
        CapStone {
            corners,
            center: at,
            c: geometry::Perspective([1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0]),
        }
    }

    fn square(x: i32, y: i32) -> [Point; 4] {
        [
            Point { x, y },
            Point { x: x + 7, y },
            Point { x: x + 7, y: y + 7 },
            Point { x, y: y + 7 },
        ]
    }

    #[test]
    fn a_timing_pattern_without_a_change_of_color_is_no_grid() {
        let img = PreparedImage::prepare_from_bitmap(30, 30, |_, _| false);
        let group = CapStoneGroup(
            capstone(Point { x: 3, y: 3 }, square(0, 0)),
            capstone(Point { x: 20, y: 3 }, square(17, 0)),
            capstone(Point { x: 3, y: 20 }, square(0, 17)),
        );
        assert_eq!(measure_timing_pattern(&img, &group), 0);
    }

    #[test]
    fn a_group_of_capstones_at_the_ends_of_the_range_is_read_without_overflow() {
        let mut img = PreparedImage::prepare_from_bitmap(30, 30, |_, _| false);
        let at = |x, y| capstone(Point { x, y }, square(0, 0));
        let group = CapStoneGroup(at(i32::MIN, i32::MIN), at(0, 0), at(i32::MAX, i32::MAX));
        assert!(SkewedGridLocation::from_group(&mut img, group).is_none());
    }

    #[test]
    fn corners_that_make_no_perspective_when_rotated_are_no_capstone() {
        let mut cap = capstone(Point { x: 3, y: 3 }, [Point { x: 5, y: 5 }; 4]);
        assert!(rotate_capstone(&mut cap, &Point { x: 0, y: 0 }, (1, 1)).is_none());
    }

    #[test]
    fn the_leftmost_finder_takes_rows_far_from_the_origin() {
        let mut finder = LeftMostFinder {
            line_p: (100_000, 100_000),
            best: Point { x: 0, y: 0 },
            score: i128::MAX,
        };
        finder.update(Row {
            left: 100_000,
            right: 100_000,
            y: 100_000,
        });
        assert_eq!(
            finder.best,
            Point {
                x: 100_000,
                y: 100_000
            }
        );
    }

    #[test]
    fn the_search_for_an_alignment_pattern_starts_at_the_end_of_the_range() {
        // The seed is two columns from the end of the plane (a size estimate
        // of one pixel), and the spiral steps past it.
        let mut img = PreparedImage::prepare_from_bitmap(30, 30, |_, _| false);
        let c = capstone(Point { x: 3, y: 3 }, square(0, 0));
        let seed = Point {
            x: i32::MAX - 2,
            y: 10,
        };
        assert_eq!(find_alignment_pattern(&mut img, seed, &c, &c), None);
    }
}
