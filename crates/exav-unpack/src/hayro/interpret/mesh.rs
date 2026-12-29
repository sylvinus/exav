use crate::hayro::interpret::canvas::{Canvas, bounds};
use crate::hayro::interpret::color::ColorComponents;
use crate::hayro::interpret::encode::EncodedShadingPattern;
use crate::hayro::interpret::function::MAX_COMPONENTS;
use crate::hayro::interpret::function::stop::gives_up;
use crate::hayro::interpret::gradient::{ColorLut, function_lut};
use crate::hayro::interpret::shading::{Patch, ShadingFunction, ShadingType, Triangle};
use kurbo::{Affine, Point, Rect};

const MESH_SEGMENT: f64 = 8.0;
const MAX_DEPTH: u32 = 10;
const MAX_PIECES: f64 = (1 << 20) as f64;

pub(crate) fn draw_mesh(
    canvas: &mut Canvas,
    shading_type: &ShadingType,
    transform: Affine,
    pattern: &EncodedShadingPattern,
) {
    match shading_type {
        ShadingType::TriangleMesh {
            triangles,
            function,
        } => {
            let triangles = || {
                triangles
                    .iter()
                    .map(|triangle| CanvasTriangle::new(triangle, transform))
            };

            if let Some(function) = function {
                let corner_colors = triangles().flat_map(|t| t.colors);
                let colors = Parameter::new(function, corner_colors, pattern);
                draw_triangles(canvas, triangles(), 0, &colors);
            } else {
                let colors = Direct { pattern };
                let depth = if colors.is_linear() {
                    0
                } else {
                    let pieces = triangles().map(|t| (t.extent(), t.bounds()));
                    mesh_depth(canvas.bounds(), pieces)
                };

                draw_triangles(canvas, triangles(), depth, &colors);
            }
        }
        ShadingType::PatchMesh { patches, function } => {
            let patches = || {
                patches
                    .iter()
                    .map(|patch| CanvasPatch::new(patch, transform))
            };
            let pieces = patches().map(|p| (p.extent(), p.bounds()));
            let depth = mesh_depth(canvas.bounds(), pieces);

            if let Some(function) = function {
                let corner_colors = patches().flat_map(|p| p.colors.as_flattened());
                let colors = Parameter::new(function, corner_colors, pattern);
                draw_patches(canvas, patches(), depth, &colors);
            } else {
                draw_patches(canvas, patches(), depth, &Direct { pattern });
            }
        }
        _ => {}
    }
}

/// The steps it takes to draw a piece of a mesh divided `depth` times.
fn steps(canvas: &Canvas, piece: Rect, depth: u32) -> usize {
    let seen = piece.intersect(canvas.bounds());
    let pixels = seen.width().max(0.0) * seen.height().max(0.0);
    (64 << (2 * depth)) + pixels as usize
}

fn mesh_depth(canvas: Rect, pieces: impl Iterator<Item = (f64, Rect)>) -> u32 {
    let mut max_extent: f64 = 0.0;
    let mut visible_area = 0.0;

    for (extent, bounds) in pieces {
        if !bounds.overlaps(canvas) {
            continue;
        }

        let area = bounds.area();
        max_extent = max_extent.max(extent);
        visible_area += if area > 0.0 {
            bounds.intersect(canvas).area() / area
        } else {
            1.0
        };
    }

    let mut depth = (max_extent / MESH_SEGMENT)
        .log2()
        .ceil()
        .clamp(0.0, MAX_DEPTH as f64) as u32;

    while depth > 0 && visible_area * 4.0_f64.powi(depth as i32) > MAX_PIECES {
        depth -= 1;
    }

    depth
}

trait MeshColors<const N: usize> {
    fn values(&self, components: &[f32]) -> [f32; N];
    fn shade(&self, values: &[f32; N]) -> [f32; 4];
}

struct Parameter {
    lut: ColorLut,
    t0: f32,
    scale: f32,
}

impl Parameter {
    fn new<'a>(
        function: &ShadingFunction,
        colors: impl Iterator<Item = &'a ColorComponents>,
        pattern: &EncodedShadingPattern,
    ) -> Self {
        let (t0, t1) = colors
            .filter_map(|c| c.first().copied())
            .fold((f32::INFINITY, f32::NEG_INFINITY), |(lo, hi), t| {
                (lo.min(t), hi.max(t))
            });
        let (t0, t1) = if t0 <= t1 { (t0, t1) } else { (0.0, 0.0) };

        Self {
            lut: function_lut(function, [t0, t1], pattern),
            t0,
            scale: if t1 > t0 { 1.0 / (t1 - t0) } else { 0.0 },
        }
    }
}

impl MeshColors<1> for Parameter {
    fn values(&self, components: &[f32]) -> [f32; 1] {
        [(components.first().copied().unwrap_or(0.0) - self.t0) * self.scale]
    }

    fn shade(&self, values: &[f32; 1]) -> [f32; 4] {
        self.lut.get(values[0])
    }
}

struct Direct<'a> {
    pattern: &'a EncodedShadingPattern,
}

impl Direct<'_> {
    fn is_linear(&self) -> bool {
        self.pattern.color_space.is_device_gray_or_rgb() && self.pattern.transfer_function.is_none()
    }
}

impl MeshColors<4> for Direct<'_> {
    fn values(&self, components: &[f32]) -> [f32; 4] {
        self.pattern.convert(components)
    }

    fn shade(&self, values: &[f32; 4]) -> [f32; 4] {
        *values
    }
}

fn mix<'a, const K: usize>(
    colors: [&ColorComponents; K],
    weights: [f32; K],
    out: &'a mut [f32; MAX_COMPONENTS],
) -> &'a [f32] {
    let len = colors
        .iter()
        .map(|c| c.len())
        .min()
        .unwrap_or(0)
        .min(MAX_COMPONENTS);

    for (i, out) in out[..len].iter_mut().enumerate() {
        *out = colors
            .iter()
            .zip(weights)
            .map(|(color, weight)| color[i] * weight)
            .sum();
    }

    &out[..len]
}

struct CanvasTriangle<'a> {
    points: [Point; 3],
    colors: [&'a ColorComponents; 3],
}

impl<'a> CanvasTriangle<'a> {
    fn new(triangle: &'a Triangle, transform: Affine) -> Self {
        Self {
            points: triangle.vertices.each_ref().map(|v| transform * v.point),
            colors: triangle.vertices.each_ref().map(|v| &v.colors),
        }
    }

    fn extent(&self) -> f64 {
        let [a, b, c] = self.points;
        (a - b).hypot().max((b - c).hypot()).max((c - a).hypot())
    }

    fn bounds(&self) -> Rect {
        bounds(&self.points)
    }
}

fn draw_triangles<'a, const N: usize>(
    canvas: &mut Canvas,
    triangles: impl Iterator<Item = CanvasTriangle<'a>>,
    depth: u32,
    colors: &impl MeshColors<N>,
) {
    const CORNERS: [[f32; 3]; 3] = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

    for triangle in triangles {
        if gives_up(steps(canvas, triangle.bounds(), depth)) {
            return;
        }
        draw_triangle_piece(canvas, &triangle, triangle.points, CORNERS, depth, colors);
    }
}

fn draw_triangle_piece<const N: usize>(
    canvas: &mut Canvas,
    triangle: &CanvasTriangle<'_>,
    points: [Point; 3],
    weights: [[f32; 3]; 3],
    depth: u32,
    colors: &impl MeshColors<N>,
) {
    if !canvas.is_visible(&points) {
        return;
    }

    if depth == 0 {
        let mut buffer = [0.0; MAX_COMPONENTS];
        let values = weights.map(|w| colors.values(mix(triangle.colors, w, &mut buffer)));
        canvas.fill_triangle(points, values, &|v| colors.shade(v));

        return;
    }

    let [p0, p1, p2] = points;
    let [w0, w1, w2] = weights;
    let (m01, m12, m20) = (p0.midpoint(p1), p1.midpoint(p2), p2.midpoint(p0));
    let mid = |a: [f32; 3], b: [f32; 3]| [0, 1, 2].map(|i| 0.5 * (a[i] + b[i]));
    let (n01, n12, n20) = (mid(w0, w1), mid(w1, w2), mid(w2, w0));

    for (points, weights) in [
        ([p0, m01, m20], [w0, n01, n20]),
        ([m01, p1, m12], [n01, w1, n12]),
        ([m20, m12, p2], [n20, n12, w2]),
        ([m01, m12, m20], [n01, n12, n20]),
    ] {
        draw_triangle_piece(canvas, triangle, points, weights, depth - 1, colors);
    }
}

struct CanvasPatch<'a> {
    points: [[Point; 4]; 4],
    colors: &'a [[ColorComponents; 2]; 2],
}

impl<'a> CanvasPatch<'a> {
    fn new(patch: &'a Patch, transform: Affine) -> Self {
        Self {
            points: patch
                .control_points
                .map(|column| column.map(|p| transform * p)),
            colors: &patch.colors,
        }
    }

    fn extent(&self) -> f64 {
        let length = |points: [Point; 4]| points.windows(2).map(|w| (w[1] - w[0]).hypot()).sum();
        let columns = self.points.map(length);
        let rows = [0, 1, 2, 3].map(|j| length(self.points.map(|column| column[j])));

        columns.into_iter().chain(rows).fold(0.0, f64::max)
    }

    fn bounds(&self) -> Rect {
        bounds(self.points.as_flattened())
    }

    fn components<'b>(&self, u: f32, v: f32, out: &'b mut [f32; MAX_COMPONENTS]) -> &'b [f32] {
        let [[c00, c01], [c10, c11]] = self.colors;
        let weights = [(1.0 - u) * (1.0 - v), (1.0 - u) * v, u * (1.0 - v), u * v];

        mix([c00, c01, c10, c11], weights, out)
    }
}

/// The most corners of one patch whose values are kept.
const CORNERS_KEPT: usize = 4096;

/// The values at the corners of one patch's pieces. A corner belongs to up to
/// four pieces, and a colour converted through a profile is not cheap. Each
/// slot holds one corner, a later one taking the place of an earlier.
struct Corners<const N: usize> {
    /// One slot for each corner while there is room.
    kept: Vec<Option<([u32; 2], [f32; N])>>,
    /// The corners along `u` of the finest pieces.
    across: usize,
}

impl<const N: usize> Corners<N> {
    fn new(depth: u32) -> Self {
        let across = (1 << depth) + 1;
        Self {
            kept: vec![None; (across * across).min(CORNERS_KEPT)],
            across,
        }
    }

    fn get(&mut self, u: f32, v: f32, make: impl FnOnce() -> [f32; N]) -> [f32; N] {
        let pieces = (self.across - 1) as f32;
        let at = (v * pieces) as usize * self.across + (u * pieces) as usize;
        let key = [u.to_bits(), v.to_bits()];
        let len = self.kept.len();
        let slot = &mut self.kept[at % len];
        match slot {
            Some((held, values)) if *held == key => *values,
            _ => slot.insert((key, make())).1,
        }
    }
}

fn draw_patches<'a, const N: usize>(
    canvas: &mut Canvas,
    patches: impl Iterator<Item = CanvasPatch<'a>>,
    depth: u32,
    colors: &impl MeshColors<N>,
) {
    let mut corners = Corners::new(depth);
    for patch in patches {
        if gives_up(steps(canvas, patch.bounds(), depth)) {
            return;
        }
        corners.kept.fill(None);
        let ranges = [[0.0, 1.0]; 2];
        draw_patch_piece(
            canvas,
            &patch,
            patch.points,
            ranges,
            [depth; 2],
            colors,
            &mut corners,
        );
    }
}

fn draw_patch_piece<const N: usize>(
    canvas: &mut Canvas,
    patch: &CanvasPatch<'_>,
    points: [[Point; 4]; 4],
    [u_range, v_range]: [[f32; 2]; 2],
    [u_depth, v_depth]: [u32; 2],
    colors: &impl MeshColors<N>,
    corners: &mut Corners<N>,
) {
    if !canvas.is_visible(points.as_flattened()) {
        return;
    }

    let halves = |[a, b]: [f32; 2]| [[a, 0.5 * (a + b)], [0.5 * (a + b), b]];

    if v_depth > 0 {
        let (low, high) = split_rows(points);

        for (points, v_range) in [low, high].into_iter().zip(halves(v_range)) {
            let ranges = [u_range, v_range];
            draw_patch_piece(
                canvas,
                patch,
                points,
                ranges,
                [u_depth, v_depth - 1],
                colors,
                corners,
            );
        }
    } else if u_depth > 0 {
        let (low, high) = split_columns(points);

        for (points, u_range) in [low, high].into_iter().zip(halves(u_range)) {
            let ranges = [u_range, v_range];
            draw_patch_piece(
                canvas,
                patch,
                points,
                ranges,
                [u_depth - 1, v_depth],
                colors,
                corners,
            );
        }
    } else {
        let ([u0, u1], [v0, v1]) = (u_range, v_range);
        let mut buffer = [0.0; MAX_COMPONENTS];
        let mut values =
            |u, v| corners.get(u, v, || colors.values(patch.components(u, v, &mut buffer)));
        let (c00, c10, c01, c11) = (
            values(u0, v0),
            values(u1, v0),
            values(u0, v1),
            values(u1, v1),
        );
        let (p00, p10, p01, p11) = (points[0][0], points[3][0], points[0][3], points[3][3]);
        let shade = |v: &[f32; N]| colors.shade(v);

        canvas.fill_triangle([p00, p10, p01], [c00, c10, c01], &shade);
        canvas.fill_triangle([p10, p11, p01], [c10, c11, c01], &shade);
    }
}

fn split_rows(points: [[Point; 4]; 4]) -> ([[Point; 4]; 4], [[Point; 4]; 4]) {
    let split = points.map(split_cubic);

    (split.map(|(low, _)| low), split.map(|(_, high)| high))
}

fn split_columns(points: [[Point; 4]; 4]) -> ([[Point; 4]; 4], [[Point; 4]; 4]) {
    let mut low = points;
    let mut high = points;

    for j in 0..4 {
        let (l, h) = split_cubic(points.map(|column| column[j]));

        for i in 0..4 {
            low[i][j] = l[i];
            high[i][j] = h[i];
        }
    }

    (low, high)
}

fn split_cubic([p0, p1, p2, p3]: [Point; 4]) -> ([Point; 4], [Point; 4]) {
    let (p01, p12, p23) = (p0.midpoint(p1), p1.midpoint(p2), p2.midpoint(p3));
    let (p012, p123) = (p01.midpoint(p12), p12.midpoint(p23));
    let p0123 = p012.midpoint(p123);

    ([p0, p01, p012, p0123], [p0123, p123, p23, p3])
}

#[cfg(test)]
mod tests {
    use super::{CanvasPatch, MeshColors, draw_patches};
    use crate::hayro::interpret::canvas::Canvas;
    use crate::hayro::interpret::color::ColorComponents;
    use core::cell::Cell;
    use kurbo::Point;

    /// Red is the component given, and each value made is counted.
    struct Counting(Cell<usize>);

    impl MeshColors<1> for Counting {
        fn values(&self, components: &[f32]) -> [f32; 1] {
            self.0.set(self.0.get() + 1);
            [components[0]]
        }

        fn shade(&self, values: &[f32; 1]) -> [f32; 4] {
            [values[0], 0.0, 0.0, 1.0]
        }
    }

    #[test]
    fn a_corner_shared_by_pieces_of_a_patch_is_made_once() {
        // A square of 64 pixels whose component is `u`, from left to right.
        let points = [0.0, 1.0, 2.0, 3.0]
            .map(|i| [0.0, 1.0, 2.0, 3.0].map(|j| Point::new(i * 64.0 / 3.0, j * 64.0 / 3.0)));
        let colour = |c: f32| ColorComponents::from_slice(&[c]);
        let colors = [[colour(0.0), colour(0.0)], [colour(1.0), colour(1.0)]];
        let mut canvas = Canvas::new(64, 64, [0.0; 4]);
        let counting = Counting(Cell::new(0));
        let patch = CanvasPatch {
            points,
            colors: &colors,
        };

        draw_patches(&mut canvas, core::iter::once(patch), 3, &counting);

        // 8 by 8 pieces have 9 by 9 corners.
        assert_eq!(counting.0.get(), 81);
        for (x, y) in [(0, 0), (20, 41), (63, 63)] {
            let red = canvas.pixels[y * 64 + x][0];
            assert!(
                (red - (x as f32 + 0.5) / 64.0).abs() < 1e-4,
                "{x},{y}: {red}"
            );
        }
    }
}
