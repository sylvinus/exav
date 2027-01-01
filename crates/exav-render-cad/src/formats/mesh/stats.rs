//! What a part measures: its surface, its volume when it is a closed solid,
//! how many pieces it is in, and where it is not watertight. Measured on the
//! triangles of a [`Scene`], in the units of its coordinates: the file says
//! none for STL, OBJ and PLY. The triangles of no area that the file has and
//! the scene does not draw (see [`Scene::undrawn`]) are counted, and are no
//! part of the surface: they close an open edge where a writer left a
//! T-junction, and invent none.

use super::{Batch, Scene, cross, dot, sub};

/// The figures of a [`Scene`]'s triangles. A viewer shows them with the
/// bounding box, `Scene::bounds`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Stats {
    /// Triangles the file has: the ones drawn and the ones of no area.
    pub triangles: usize,
    /// Of them, the ones of no area. They are not drawn, they have no part in
    /// the area, the volume, the pieces or the points, and they change the
    /// edges only where they close one that a single triangle with an area
    /// has (a T-junction the writer left): the surface is not found open
    /// where the file has it closed.
    pub no_area: usize,
    /// Distinct points among the corners of the triangles with an area, by
    /// coordinates.
    pub vertices: usize,
    /// Total area of the triangles.
    pub area: f64,
    /// What the surface encloses; `None` unless it is closed (see
    /// [`Stats::closed`]), as a volume of anything else means nothing.
    pub volume: Option<f64>,
    /// Pieces of the surface, two being one when they share a vertex.
    pub shells: usize,
    /// Edges that a single triangle has: where the surface is open.
    pub open_edges: usize,
    /// Edges that more than two triangles share.
    pub non_manifold_edges: usize,
    /// Edges that two triangles both run along in the same direction: facets
    /// that disagree on which side is out.
    pub flipped_edges: usize,
    /// The file held more triangles than were read, or a face was not drawn
    /// exactly: these are the figures of what was read.
    pub partial: bool,
}

impl Stats {
    /// Every edge is shared by two triangles that agree on the outside, and
    /// there is a triangle with an area.
    pub fn closed(&self) -> bool {
        self.triangles > self.no_area
            && self.open_edges == 0
            && self.non_manifold_edges == 0
            && self.flipped_edges == 0
    }
}

/// The corners of a scene's triangles, numbered through its batches and then
/// through its undrawn triangles.
struct Corners<'a> {
    batches: &'a [Batch],
    undrawn: &'a [[[f32; 3]; 3]],
    /// The number of the first corner of each batch.
    starts: Vec<usize>,
    /// Corners in the batches: the undrawn ones come after.
    drawn: usize,
    total: usize,
}

impl<'a> Corners<'a> {
    fn new(batches: &'a [Batch], undrawn: &'a [[[f32; 3]; 3]]) -> Self {
        let mut starts = Vec::with_capacity(batches.len());
        let mut total = 0;
        for b in batches {
            starts.push(total);
            total += b.indices.len() / 3 * 3;
        }
        Corners {
            batches,
            undrawn,
            starts,
            drawn: total,
            total: total + undrawn.len() * 3,
        }
    }

    /// The coordinates of corner `c`, as the bits that name a point: a
    /// negative zero is zero.
    fn key(&self, c: usize) -> [u32; 3] {
        if c >= self.drawn {
            let at = c - self.drawn;
            return self.undrawn[at / 3][at % 3].map(|v| (v + 0.0).to_bits());
        }
        let b = match self.batches.len() {
            1 => 0,
            _ => self.starts.partition_point(|&s| s <= c) - 1,
        };
        let batch = &self.batches[b];
        let at = batch.indices[c - self.starts[b]] as usize * 3;
        [0, 1, 2].map(|k| (batch.positions[at + k] + 0.0).to_bits())
    }
}

/// How many piles the corners are dealt into.
const PILES: usize = 1 << 16;

/// Which pile a point is in: its coordinate on the axis the scene reaches
/// farthest along, in equal steps of that range, so that a part far from the
/// origin, or flat in one direction, is dealt out as well as any.
struct Piles {
    axis: usize,
    low: f64,
    scale: f64,
}

impl Piles {
    fn new(bounds: Option<[[f32; 3]; 2]>) -> Self {
        let b = bounds.unwrap_or([[0.0; 3]; 2]);
        let reach = |k: usize| f64::from(b[1][k]) - f64::from(b[0][k]);
        let axis = (0..3)
            .max_by(|&i, &j| reach(i).total_cmp(&reach(j)))
            .unwrap_or(0);
        let low = f64::from(b[0][axis]);
        let scale = if reach(axis) > 0.0 {
            (PILES - 1) as f64 / reach(axis)
        } else {
            0.0
        };
        Piles { axis, low, scale }
    }

    fn of(&self, key: [u32; 3]) -> usize {
        let v = f64::from(f32::from_bits(key[self.axis]));
        // A coordinate outside the range (it cannot be) saturates.
        (((v - self.low) * self.scale) as usize).min(PILES - 1)
    }
}

/// A number for each corner, the same for corners at the same point, from 0
/// without gaps, and how many there are. Not by a hash, which a file could
/// steer into collisions: the corners are dealt into piles by one coordinate,
/// and each pile is sorted (so the work is that of a sort at worst, `n log n`,
/// and of piles that fit the cache at best).
fn weld(corners: &Corners, piles: &Piles) -> (Vec<u32>, usize) {
    let mut start = vec![0u32; PILES + 1];
    for c in 0..corners.total {
        start[piles.of(corners.key(c)) + 1] += 1;
    }
    for p in 0..PILES {
        start[p + 1] += start[p];
    }
    let mut order = vec![0u32; corners.total];
    let mut fill = start.clone();
    for c in 0..corners.total {
        let p = piles.of(corners.key(c));
        order[fill[p] as usize] = c as u32;
        fill[p] += 1;
    }
    drop(fill);
    let mut ids = vec![0u32; corners.total];
    let mut points = 0u32;
    let mut pile: Vec<([u32; 3], u32)> = Vec::new();
    for p in 0..PILES {
        let members = &order[start[p] as usize..start[p + 1] as usize];
        if members.is_empty() {
            continue;
        }
        pile.clear();
        pile.extend(members.iter().map(|&c| (corners.key(c as usize), c)));
        pile.sort_unstable();
        let mut last = None;
        for &(key, c) in &pile {
            if last != Some(key) {
                last = Some(key);
                points += 1;
            }
            ids[c as usize] = points - 1;
        }
    }
    (ids, points as usize)
}

/// Whether two corners of the triangle are the same point: it has collapsed
/// to a segment, and has no area (nor has any triangle drawn: this is the
/// guard of a scene whose batches hold one).
fn collapsed(t: &[u32]) -> bool {
    t[0] == t[1] || t[1] == t[2] || t[2] == t[0]
}

/// The edges of the welded triangles that have an area (`ids`), by the number
/// of the lower point and then of the higher: how many triangles use each and
/// which way they run. The triangles of no area (`slivers`, welded as `ids`
/// are) use an edge only to close it: where one triangle with an area has the
/// edge alone, any number of them on it make it two uses, and it is not open.
/// Where the triangles with an area use it twice or more, or not at all, they
/// count for nothing. Returns the open, the non-manifold and the flipped
/// edges.
fn edges(ids: &[u32], slivers: &[u32], vertices: usize) -> (usize, usize, usize) {
    // The edges the triangles of no area lie along, as `lower << 32 | higher`.
    let mut closing: Vec<u64> = slivers
        .as_chunks::<3>()
        .0
        .iter()
        .flat_map(|t| (0..3).map(|k| (t[k], t[(k + 1) % 3])))
        .filter(|(a, b)| a != b)
        .map(|(a, b)| u64::from(a.min(b)) << 32 | u64::from(a.max(b)))
        .collect();
    closing.sort_unstable();
    closing.dedup();
    // Dealt to the lower point of each edge (a counting sort), then each
    // point's edges sorted: `higher << 1 | direction`.
    let mut end = vec![0u32; vertices + 1];
    for t in ids.as_chunks::<3>().0.iter().filter(|t| !collapsed(&t[..])) {
        for k in 0..3 {
            let (a, b) = (t[k], t[(k + 1) % 3]);
            end[a.min(b) as usize + 1] += 1;
        }
    }
    for v in 0..vertices {
        end[v + 1] += end[v];
    }
    let total = end[vertices] as usize;
    // `end[v]` is where the edges of `v` start, and ends as where they end.
    let mut words = vec![0u32; total];
    for t in ids.as_chunks::<3>().0.iter().filter(|t| !collapsed(&t[..])) {
        for k in 0..3 {
            let (a, b) = (t[k], t[(k + 1) % 3]);
            let low = a.min(b) as usize;
            words[end[low] as usize] = a.max(b) << 1 | u32::from(a > b);
            end[low] += 1;
        }
    }
    let (mut open, mut non_manifold, mut flipped) = (0, 0, 0);
    let mut from = 0usize;
    for (low, &to) in end[..vertices].iter().enumerate() {
        let to = to as usize;
        let mine = &mut words[from..to];
        mine.sort_unstable();
        for run in mine.chunk_by(|x, y| x >> 1 == y >> 1) {
            match run.len() {
                1 => {
                    let edge = (low as u64) << 32 | u64::from(run[0] >> 1);
                    open += usize::from(closing.binary_search(&edge).is_err());
                }
                2 => {
                    if run[0] & 1 == run[1] & 1 {
                        flipped += 1;
                    }
                }
                _ => non_manifold += 1,
            }
        }
        from = to;
    }
    (open, non_manifold, flipped)
}

/// The figures of a scene's triangles, or `None` for a scene of none, or one
/// with more corners or points than the numbers used can name. The triangles
/// of no area (`Scene::undrawn`) are counted in `triangles` and `no_area` and
/// nothing else: they close an edge only where a single triangle with an area
/// has it (see `edges`), and they have no part in the area, the volume, the
/// points or the pieces (closing an edge joins what its triangle joins).
///
/// The work is `n log n` at worst in the triangles and its memory about 8
/// bytes a corner at most beyond the scene's own (the points of two corners
/// in three being shared, the usual mesh, less).
pub fn measure(scene: &Scene) -> Option<Stats> {
    let corners = Corners::new(&scene.batches, &scene.undrawn);
    if corners.total == 0 || u32::try_from(corners.total).is_err() {
        return None;
    }
    let origin = scene.bounds.map_or([0.0; 3], |b| b[0].map(f64::from));
    let (mut area, mut signed) = (0.0f64, 0.0f64);
    for b in &scene.batches {
        let point = |i: u32| -> [f32; 3] {
            let at = i as usize * 3;
            [b.positions[at], b.positions[at + 1], b.positions[at + 2]]
        };
        for t in b.indices.as_chunks::<3>().0 {
            let q = [point(t[0]), point(t[1]), point(t[2])].map(|c| sub(c.map(f64::from), origin));
            let n = cross(sub(q[1], q[0]), sub(q[2], q[0]));
            area += dot(n, n).sqrt() / 2.0;
            signed += dot(q[0], cross(q[1], q[2])) / 6.0;
        }
    }
    let (all, points) = weld(&corners, &Piles::new(scene.bounds));
    // An edge names its points in 31 bits and its direction in one.
    if points >= 1 << 31 {
        return None;
    }
    let (ids, slivers) = all.split_at(corners.drawn);
    let (open_edges, non_manifold_edges, flipped_edges) = edges(ids, slivers, points);
    // The points of the triangles with an area, which are the ones counted
    // and the ones the pieces are made of.
    let mut used = vec![false; points];
    for &p in ids {
        used[p as usize] = true;
    }
    let vertices = used.iter().filter(|&&u| u).count();
    // Pieces: the points the triangles join, by union and find.
    let mut parent: Vec<u32> = (0..points as u32).collect();
    let find = |parent: &mut Vec<u32>, mut v: u32| -> u32 {
        while parent[v as usize] != v {
            let up = parent[parent[v as usize] as usize];
            parent[v as usize] = up;
            v = up;
        }
        v
    };
    for t in ids.as_chunks::<3>().0 {
        for k in 1..3 {
            let (a, b) = (find(&mut parent, t[0]), find(&mut parent, t[k]));
            if a != b {
                parent[a.max(b) as usize] = a.min(b);
            }
        }
    }
    let shells = (0..points as u32)
        .filter(|&v| used[v as usize] && find(&mut parent, v) == v)
        .count();
    let mut stats = Stats {
        triangles: corners.total / 3,
        no_area: scene.undrawn.len(),
        vertices,
        area,
        volume: None,
        shells,
        open_edges,
        non_manifold_edges,
        flipped_edges,
        partial: scene.warnings.truncated > 0 || scene.warnings.inexact_faces > 0,
    };
    // A solid turned inside out has a negative sum.
    if stats.closed() {
        stats.volume = Some(signed.abs());
    }
    Some(stats)
}

#[cfg(test)]
mod tests {
    use super::super::{Batch, grow};
    use super::*;

    /// A scene of one batch of the triangles, each with corners of its own.
    fn scene(triangles: &[[[f32; 3]; 3]]) -> Scene {
        let mut batch = Batch::default();
        for (n, t) in triangles.iter().enumerate() {
            for c in t {
                batch.positions.extend_from_slice(c);
            }
            let base = n as u32 * 3;
            batch.indices.extend_from_slice(&[base, base + 1, base + 2]);
        }
        let mut scene = Scene::default();
        grow(&mut scene.bounds, &batch.positions);
        scene.batches.push(batch);
        scene
    }

    fn assert_near(volume: Option<f64>, expected: f64) {
        let v = volume.expect("a closed surface has a volume");
        assert!((v - expected).abs() < 1e-9, "{v} against {expected}");
    }

    /// A cube's twelve triangles, outward: the unit cube moved by `at` and
    /// scaled by `scale`.
    fn cube(at: f32, scale: f32) -> Vec<[[f32; 3]; 3]> {
        const CORNERS: [[f32; 3]; 8] = [
            [0., 0., 0.],
            [1., 0., 0.],
            [1., 1., 0.],
            [0., 1., 0.],
            [0., 0., 1.],
            [1., 0., 1.],
            [1., 1., 1.],
            [0., 1., 1.],
        ];
        let p = |i: usize| CORNERS[i].map(|v| at + scale * v);
        [
            [0, 3, 2, 1],
            [4, 5, 6, 7],
            [0, 1, 5, 4],
            [1, 2, 6, 5],
            [2, 3, 7, 6],
            [3, 0, 4, 7],
        ]
        .iter()
        .flat_map(|q| [[p(q[0]), p(q[1]), p(q[2])], [p(q[0]), p(q[2]), p(q[3])]])
        .collect()
    }

    #[test]
    fn a_cube_is_one_closed_shell_of_volume_eight() {
        let s = measure(&scene(&cube(0.0, 2.0))).unwrap();
        assert_eq!((s.triangles, s.vertices, s.shells), (12, 8, 1));
        assert_near(s.volume, 8.0);
        assert!((s.area - 24.0).abs() < 1e-9);
        assert!(s.closed());
        assert_eq!(
            (s.open_edges, s.non_manifold_edges, s.flipped_edges),
            (0, 0, 0)
        );
    }

    #[test]
    fn a_missing_facet_leaves_three_open_edges_and_no_volume() {
        let mut t = cube(0.0, 1.0);
        t.pop();
        let s = measure(&scene(&t)).unwrap();
        assert_eq!(s.open_edges, 3);
        assert_eq!(s.volume, None);
        assert!(!s.closed());
    }

    #[test]
    fn two_separate_cubes_are_two_shells_and_a_flipped_facet_is_counted() {
        let mut t = cube(0.0, 1.0);
        t.extend(cube(5.0, 1.0));
        let s = measure(&scene(&t)).unwrap();
        assert_eq!((s.shells, s.vertices), (2, 16));
        assert_near(s.volume, 2.0);
        // Turn one facet round: its three edges now run as its neighbours'.
        t[0].swap(1, 2);
        let s = measure(&scene(&t)).unwrap();
        assert_eq!(s.flipped_edges, 3);
        assert_eq!(s.volume, None);
    }

    #[test]
    fn facets_that_meet_at_one_point_are_one_shell() {
        // The shared point is the third corner of both, written with a
        // negative zero in the second.
        let t = [
            [[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]],
            [[5.0, 0.0, 0.0], [6.0, 0.0, 0.0], [-0.0, 0.0, 1.0]],
            [[9.0, 9.0, 9.0], [9.0, 8.0, 9.0], [8.0, 9.0, 9.0]],
        ];
        let s = measure(&scene(&t)).unwrap();
        assert_eq!((s.shells, s.vertices), (2, 8));
    }

    #[test]
    fn a_third_facet_on_an_edge_is_non_manifold() {
        let mut t = cube(0.0, 1.0);
        t.push([[0.0, 0.0, 0.0], [1.0, 0.0, 0.0], [0.5, -1.0, 0.0]]);
        let s = measure(&scene(&t)).unwrap();
        assert_eq!(s.non_manifold_edges, 1);
        assert_eq!(s.volume, None);
    }

    /// A cube of side 2 whose first facet is cut in two at the middle of the
    /// cube's edge it shares with its neighbour: the neighbour's edge is whole
    /// and the cut facets' are halves, so three edges are open. Returns the
    /// facets, and the triangle of no area on the edge that closes the crack.
    fn cube_with_a_crack() -> (Vec<[[f32; 3]; 3]>, [[f32; 3]; 3]) {
        let mut t = cube(0.0, 2.0);
        let [a, b, c] = t[0];
        let m = [0.0, 1.0, 0.0];
        assert_eq!((a, b), ([0.0; 3], [0.0, 2.0, 0.0]));
        t[0] = [a, m, c];
        t.push([m, b, c]);
        (t, [m, a, b])
    }

    #[test]
    fn a_crack_between_facets_is_open_until_a_triangle_of_no_area_closes_it() {
        let (t, sliver) = cube_with_a_crack();
        let s = measure(&scene(&t)).unwrap();
        assert_eq!((s.open_edges, s.volume, s.no_area), (3, None, 0));

        let mut with = scene(&t);
        with.undrawn.push(sliver);
        let s = measure(&with).unwrap();
        assert_eq!((s.triangles, s.no_area, s.vertices), (14, 1, 9));
        assert_eq!(
            (s.open_edges, s.non_manifold_edges, s.flipped_edges),
            (0, 0, 0)
        );
        assert_near(s.volume, 8.0);
        // It adds nothing to the surface.
        assert!((s.area - 24.0).abs() < 1e-9);
    }

    #[test]
    fn a_triangle_with_two_corners_alike_gives_no_edge_to_its_neighbours() {
        // Along an edge of the cube, which two facets already share: its two
        // sides would be a third and a fourth use of the edge.
        let mut s = scene(&cube(0.0, 1.0));
        s.undrawn.push([[0.0; 3], [0.0; 3], [1.0, 0.0, 0.0]]);
        s.undrawn.push([[0.0; 3], [-0.0, 0.0, 0.0], [0.0; 3]]);
        let m = measure(&s).unwrap();
        assert_eq!((m.triangles, m.no_area, m.vertices), (14, 2, 8));
        assert_eq!(
            (m.open_edges, m.non_manifold_edges, m.flipped_edges),
            (0, 0, 0)
        );
        assert_near(m.volume, 1.0);
    }

    #[test]
    fn a_triangle_of_no_area_that_touches_nothing_invents_no_edge_and_no_piece() {
        // Three points on a line, far from the cube.
        let mut s = scene(&cube(0.0, 1.0));
        s.undrawn
            .push([[10.0, 0.0, 0.0], [11.0, 0.0, 0.0], [12.0, 0.0, 0.0]]);
        let m = measure(&s).unwrap();
        assert_eq!(
            (m.triangles, m.no_area, m.vertices, m.shells),
            (13, 1, 8, 1)
        );
        assert_eq!(
            (m.open_edges, m.non_manifold_edges, m.flipped_edges),
            (0, 0, 0)
        );
        assert!(m.closed());
        assert_near(m.volume, 1.0);
    }

    #[test]
    fn a_triangle_of_no_area_along_an_edge_two_triangles_share_is_not_a_third_use() {
        // Along the cube's edge from (0, 0, 0) to (1, 0, 0), its middle corner
        // a point no other triangle has: that edge would be used three times,
        // and its halves once.
        let mut s = scene(&cube(0.0, 1.0));
        s.undrawn.push([[0.0; 3], [0.5, 0.0, 0.0], [1.0, 0.0, 0.0]]);
        let m = measure(&s).unwrap();
        assert_eq!(
            (m.triangles, m.no_area, m.vertices, m.shells),
            (13, 1, 8, 1)
        );
        assert_eq!(
            (m.open_edges, m.non_manifold_edges, m.flipped_edges),
            (0, 0, 0)
        );
        assert_near(m.volume, 1.0);
    }

    #[test]
    fn a_crack_of_two_points_is_closed_by_a_chain_of_two_triangles_of_no_area() {
        // The first facet's edge from a to b is cut at m1 and m2: four edges
        // are open. The two triangles of no area, (a, m1, m2) and (a, m2, b),
        // close them, and the edge from a to m2, which they share and no
        // triangle with an area has, is nothing.
        let mut t = cube(0.0, 2.0);
        let [a, b, c] = t[0];
        let (m1, m2) = ([0.0, 0.5, 0.0], [0.0, 1.5, 0.0]);
        assert_eq!((a, b), ([0.0; 3], [0.0, 2.0, 0.0]));
        t[0] = [a, m1, c];
        t.push([m1, m2, c]);
        t.push([m2, b, c]);
        let open = measure(&scene(&t)).unwrap();
        assert_eq!((open.open_edges, open.volume), (4, None));
        let mut s = scene(&t);
        s.undrawn.push([a, m1, m2]);
        s.undrawn.push([a, m2, b]);
        let m = measure(&s).unwrap();
        assert_eq!(
            (m.triangles, m.no_area, m.vertices, m.shells),
            (16, 2, 10, 1)
        );
        assert_eq!(
            (m.open_edges, m.non_manifold_edges, m.flipped_edges),
            (0, 0, 0)
        );
        assert_near(m.volume, 8.0);
        assert!((m.area - 24.0).abs() < 1e-9);
    }

    #[test]
    fn triangles_of_no_area_alone_are_no_solid() {
        let mut s = Scene::default();
        s.undrawn.push([[0.0; 3], [1.0, 0.0, 0.0], [2.0, 0.0, 0.0]]);
        let m = measure(&s).unwrap();
        assert_eq!((m.triangles, m.no_area, m.vertices, m.shells), (1, 1, 0, 0));
        assert!(!m.closed());
        assert_eq!(m.volume, None);
    }

    #[test]
    fn a_cube_turned_inside_out_has_its_volume() {
        let mut t = cube(0.0, 1.0);
        for f in &mut t {
            f.swap(1, 2);
        }
        assert_near(measure(&scene(&t)).unwrap().volume, 1.0);
    }

    #[test]
    fn a_scene_without_triangles_has_no_figures() {
        assert_eq!(measure(&Scene::default()), None);
    }

    #[test]
    fn corners_in_two_batches_are_welded_across_them() {
        let t = cube(0.0, 1.0);
        let (a, b) = t.split_at(5);
        let mut s = scene(a);
        s.batches.push(scene(b).batches.remove(0));
        let m = measure(&s).unwrap();
        assert_eq!((m.triangles, m.vertices, m.shells), (12, 8, 1));
        assert!(m.closed());
    }

    /// A torus of `n` by `m` quads, two triangles each, turned outward.
    fn torus(n: usize, m: usize) -> Vec<[[f32; 3]; 3]> {
        let p = |i: usize, j: usize| {
            let (u, v) = (
                (i % n) as f64 / n as f64 * std::f64::consts::TAU,
                (j % m) as f64 / m as f64 * std::f64::consts::TAU,
            );
            let r = 3.0 + v.cos();
            [(r * u.cos()) as f32, (r * u.sin()) as f32, v.sin() as f32]
        };
        let mut t = Vec::new();
        for i in 0..n {
            for j in 0..m {
                t.push([p(i, j), p(i + 1, j), p(i, j + 1)]);
                t.push([p(i + 1, j), p(i + 1, j + 1), p(i, j + 1)]);
            }
        }
        t
    }

    #[test]
    fn a_torus_is_one_closed_shell_whose_points_are_those_of_its_grid() {
        let m = measure(&scene(&torus(100, 64))).unwrap();
        assert_eq!((m.triangles, m.vertices, m.shells), (12_800, 6_400, 1));
        assert!(m.closed(), "{m:?}");
        // 2 pi^2 R r^2 = 59.2, a little less as a polyhedron.
        let v = m.volume.unwrap();
        assert!((57.0..59.3).contains(&v), "{v}");
    }

    #[test]
    fn a_part_far_from_the_origin_is_dealt_out_over_many_piles_and_still_welded() {
        // A torus 600 across, 500 km from the origin along x: the floats'
        // top bits are all the same there, the scene's own range is not.
        let t: Vec<[[f32; 3]; 3]> = torus(100, 64)
            .into_iter()
            .map(|tri| tri.map(|p| [p[0] * 100.0 + 500_000.0, p[1] * 100.0, p[2] * 100.0]))
            .collect();
        let s = scene(&t);
        let piles = Piles::new(s.bounds);
        let used: std::collections::HashSet<usize> = t
            .iter()
            .flatten()
            .map(|p| piles.of(p.map(|v| (v + 0.0).to_bits())))
            .collect();
        assert!(used.len() > 1000, "{} piles", used.len());
        let m = measure(&s).unwrap();
        assert_eq!((m.vertices, m.shells), (6_400, 1));
        assert!(m.closed());
    }

    #[test]
    fn points_that_share_a_first_coordinate_are_told_apart_by_the_others() {
        // A flat grid in the plane x = 0: every corner has the same first
        // coordinate, so they all fall in one pile.
        let n = 40;
        let p = |i: usize, j: usize| [0.0, i as f32, j as f32];
        let mut t = Vec::new();
        for i in 0..n {
            for j in 0..n {
                t.push([p(i, j), p(i + 1, j), p(i, j + 1)]);
                t.push([p(i + 1, j), p(i + 1, j + 1), p(i, j + 1)]);
            }
        }
        let m = measure(&scene(&t)).unwrap();
        assert_eq!(
            (m.vertices, m.shells, m.open_edges),
            ((n + 1) * (n + 1), 1, 4 * n)
        );
        assert_eq!(m.volume, None);
    }
}
