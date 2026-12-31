//! PDF shadings.

#![allow(clippy::needless_range_loop)]

use crate::hayro::interpret::CacheKey;
use crate::hayro::interpret::cache::Cache;
use crate::hayro::interpret::color::{ColorComponents, ColorSpace};
use crate::hayro::interpret::function::stop::{gave_up, gives_up};
use crate::hayro::interpret::function::{Function, interpolate};
pub use crate::hayro::interpret::pieces::Pieces;
use crate::hayro::interpret::util::{PointExt, RectExt, hash128};
use crate::hayro::smallvec::{SmallVec, smallvec};
use crate::hayro::syntax::bit_reader::BitReader;
use crate::hayro::syntax::object::Array;
use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Object;
use crate::hayro::syntax::object::Rect;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::{
    BACKGROUND, BBOX, BITS_PER_COMPONENT, BITS_PER_COORDINATE, BITS_PER_FLAG, COLORSPACE, COORDS,
    DECODE, DOMAIN, EXTEND, FUNCTION, MATRIX, SHADING_TYPE, VERTICES_PER_ROW,
};
use kurbo::{Affine, BezPath, Point, Shape};
use moxcms::RenderingIntent;
use std::sync::Arc;

/// The function supplied to a shading.
#[derive(Debug, Clone)]
pub enum ShadingFunction {
    /// A single function for all components.
    Single(Function),
    /// Multiple 1-in, 1-out functions, one for each color component.
    Multiple(Vec<Function>),
}

impl ShadingFunction {
    /// The number of output values of the shading function.
    pub fn num_outputs(&self) -> usize {
        match self {
            Self::Single(function) => function.num_outputs(),
            Self::Multiple(functions) => functions.len(),
        }
    }

    /// Evaluate the shading function for a single sample.
    pub fn eval(&self, input: &[f32], output: &mut [f32]) -> Option<()> {
        match self {
            Self::Single(function) => function.eval(input, output),
            Self::Multiple(functions) => {
                if functions.len() != output.len() {
                    return None;
                }

                for (function, output) in functions.iter().zip(output.iter_mut()) {
                    function.eval(input, std::slice::from_mut(output))?;
                }

                Some(())
            }
        }
    }

    pub(crate) fn stitching_bounds(&self) -> Vec<f32> {
        let mut bounds = vec![];

        match self {
            Self::Single(function) => bounds.extend(function.stitching_bounds()),
            Self::Multiple(functions) => {
                for function in functions {
                    bounds.extend(function.stitching_bounds());
                }
            }
        }

        bounds.sort_by(f32::total_cmp);
        bounds.dedup_by(|a, b| (*a - *b).abs() <= f32::EPSILON);
        bounds
    }
}

/// A type of shading.
#[derive(Debug)]
pub enum ShadingType {
    /// A function-based shading.
    FunctionBased {
        /// The domain of the function.
        domain: [f32; 4],
        /// A transform to apply to the shading.
        matrix: Affine,
        /// The function that should be used to evaluate the shading.
        function: ShadingFunction,
    },
    /// A radial-axial shading.
    RadialAxial {
        /// `x0 y0 x1 y1` for axial shadings, `x0 y0 r0 x1 y1 r1` for radial ones.
        coords: [f32; 6],
        /// The domain of the shading.
        domain: [f32; 2],
        /// The function forming the basis of the shading.
        function: ShadingFunction,
        /// The extends in the left/right direction of the shading.
        extend: [bool; 2],
        /// Whether the shading is axial or radial.
        axial: bool,
    },
    /// A triangle-mesh shading.
    TriangleMesh {
        /// The triangles making up the shading.
        triangles: Pieces<Triangle>,
        /// An optional function used for calculating the sampled color values.
        function: Option<ShadingFunction>,
    },
    /// A coons-patch-mesh or tensor-product-patch-mesh shading.
    PatchMesh {
        /// The patches that make up the shading.
        patches: Pieces<Patch>,
        /// An optional function used for calculating the sampled color values.
        function: Option<ShadingFunction>,
    },
    /// A dummy shading that should just be drawn transparent.
    Dummy,
}

/// A PDF shading.
#[derive(Clone, Debug)]
pub struct Shading {
    cache_key: u128,
    /// The type of shading.
    pub shading_type: Arc<ShadingType>,
    /// The color space of the shading.
    pub color_space: ColorSpace,
    /// A clip path that should be applied to the shading.
    pub clip_path: Option<BezPath>,
    /// The background color of the shading.
    pub background: Option<SmallVec<[f32; 4]>>,
    pub(crate) mesh_bounds: Option<kurbo::Rect>,
}

impl Shading {
    pub(crate) fn new(dict: &Dict<'_>, stream: Option<&Stream<'_>>, cache: &Cache) -> Option<Self> {
        let cache_key = stream.map_or_else(|| dict.cache_key(), |s| s.cache_key());

        let make =
            || cache.get_or_insert_with(cache_key, || Self::parse(dict, stream, cache, cache_key));
        let is_cut = |shading: &Option<Self>| shading.as_ref().is_some_and(Self::is_cut);

        let mut shading = make();
        if is_cut(&shading) {
            // The meshes of other pages may have taken the room.
            drop(shading);
            cache.forget(|_, shading: &Self| shading.is_mesh());
            shading = make();
        }
        let cut = is_cut(&shading);
        if cut {
            dict.ctx().xref().counters().set_cut();
        }
        // Not kept: it may be asked for again with more room or time.
        if cut || gave_up() {
            cache.forget(|id, _: &Self| id == cache_key);
        }
        shading
    }

    fn is_mesh(&self) -> bool {
        matches!(
            *self.shading_type,
            ShadingType::TriangleMesh { .. } | ShadingType::PatchMesh { .. }
        )
    }

    /// Whether a mesh has more pieces than there was room for.
    fn is_cut(&self) -> bool {
        match &*self.shading_type {
            ShadingType::TriangleMesh { triangles, .. } => triangles.cut,
            ShadingType::PatchMesh { patches, .. } => patches.cut,
            _ => false,
        }
    }

    fn parse(
        dict: &Dict<'_>,
        stream: Option<&Stream<'_>>,
        cache: &Cache,
        cache_key: u128,
    ) -> Option<Self> {
        let shading_num = dict.get::<u8>(SHADING_TYPE)?;

        let color_space = ColorSpace::new(dict.get(COLORSPACE)?, cache)?;
        // Not allowed for a shading.
        if color_space.is_pattern() {
            return None;
        }

        let mut mesh_bounds = None;
        let room = dict.ctx().xref().counters().max_decoded();
        let shading_type = match shading_num {
            1 => {
                let domain = dict.get::<[f32; 4]>(DOMAIN).unwrap_or([0.0, 1.0, 0.0, 1.0]);
                let matrix = dict
                    .get::<[f64; 6]>(MATRIX)
                    .map(Affine::new)
                    .unwrap_or_default();
                let function = read_function(dict, &color_space)?;

                ShadingType::FunctionBased {
                    domain,
                    matrix,
                    function,
                }
            }
            2 | 3 => {
                let domain = dict.get::<[f32; 2]>(DOMAIN).unwrap_or([0.0, 1.0]);
                let function = read_function(dict, &color_space)?;
                let extend = dict.get::<[bool; 2]>(EXTEND).unwrap_or([false, false]);
                // The coordinates are in units of the file's choosing: two are
                // one point when they differ by less than their rounding.
                let same = |a: f32, b: f32| (a - b).abs() <= a.abs().max(b.abs()) * 1e-6;
                let (coords, invalid) = if shading_num == 2 {
                    let read = dict.get::<[f32; 4]>(COORDS)?;
                    let invalid = same(read[0], read[2]) && same(read[1], read[3]);
                    ([read[0], read[1], read[2], read[3], 0.0, 0.0], invalid)
                } else {
                    let read = dict.get::<[f32; 6]>(COORDS)?;
                    let invalid =
                        same(read[0], read[3]) && same(read[1], read[4]) && same(read[2], read[5]);
                    (read, invalid)
                };

                let axial = shading_num == 2;

                if invalid {
                    ShadingType::Dummy
                } else {
                    ShadingType::RadialAxial {
                        domain,
                        function,
                        extend,
                        coords,
                        axial,
                    }
                }
            }
            4 => {
                let stream = stream?;
                let stream_data = stream.decoded_data().ok()?;
                let bp_coord = bits(dict, BITS_PER_COORDINATE)?;
                let bp_comp = bits(dict, BITS_PER_COMPONENT)?;
                let bpf = bits(dict, BITS_PER_FLAG)?;
                let function = read_function(dict, &color_space);
                let decode = dict
                    .get::<Array<'_>>(DECODE)?
                    .iter::<f32>()
                    .collect::<Vec<_>>();

                let (triangles, bounds) = read_free_form_triangles(
                    stream_data.as_ref(),
                    bpf,
                    bp_coord,
                    bp_comp,
                    function.is_some(),
                    &decode,
                    Pieces::new(dict.ctx().xref().counters().held(), room),
                )?;
                mesh_bounds = bounds;

                ShadingType::TriangleMesh {
                    triangles,
                    function,
                }
            }
            5 => {
                let stream = stream?;
                let stream_data = stream.decoded_data().ok()?;
                let bp_coord = bits(dict, BITS_PER_COORDINATE)?;
                let bp_comp = bits(dict, BITS_PER_COMPONENT)?;
                let function = read_function(dict, &color_space);
                let decode = dict
                    .get::<Array<'_>>(DECODE)?
                    .iter::<f32>()
                    .collect::<Vec<_>>();
                let vertices_per_row = dict.get::<u32>(VERTICES_PER_ROW)?;

                let (triangles, bounds) = read_lattice_triangles(
                    stream_data.as_ref(),
                    bp_coord,
                    bp_comp,
                    function.is_some(),
                    vertices_per_row,
                    &decode,
                    Pieces::new(dict.ctx().xref().counters().held(), room),
                )?;
                mesh_bounds = bounds;

                ShadingType::TriangleMesh {
                    triangles,
                    function,
                }
            }
            6 => {
                let stream = stream?;
                let stream_data = stream.decoded_data().ok()?;
                let bp_coord = bits(dict, BITS_PER_COORDINATE)?;
                let bp_comp = bits(dict, BITS_PER_COMPONENT)?;
                let bpf = bits(dict, BITS_PER_FLAG)?;
                let function = read_function(dict, &color_space);
                let decode = dict
                    .get::<Array<'_>>(DECODE)?
                    .iter::<f32>()
                    .collect::<Vec<_>>();

                let (patches, bounds) = read_patch_mesh(
                    stream_data.as_ref(),
                    bpf,
                    bp_coord,
                    bp_comp,
                    function.is_some(),
                    &decode,
                    PatchKind::Coons,
                    Pieces::new(dict.ctx().xref().counters().held(), room),
                )?;
                mesh_bounds = bounds;

                ShadingType::PatchMesh { patches, function }
            }
            7 => {
                let stream = stream?;
                let stream_data = stream.decoded_data().ok()?;
                let bp_coord = bits(dict, BITS_PER_COORDINATE)?;
                let bp_comp = bits(dict, BITS_PER_COMPONENT)?;
                let bpf = bits(dict, BITS_PER_FLAG)?;
                let function = read_function(dict, &color_space);
                let decode = dict
                    .get::<Array<'_>>(DECODE)?
                    .iter::<f32>()
                    .collect::<Vec<_>>();

                let (patches, bounds) = read_patch_mesh(
                    stream_data.as_ref(),
                    bpf,
                    bp_coord,
                    bp_comp,
                    function.is_some(),
                    &decode,
                    PatchKind::TensorProduct,
                    Pieces::new(dict.ctx().xref().counters().held(), room),
                )?;
                mesh_bounds = bounds;

                ShadingType::PatchMesh { patches, function }
            }
            _ => return None,
        };

        let bbox = dict.get::<Rect>(BBOX).map(|r| r.to_kurbo());
        let background = dict
            .get::<Array<'_>>(BACKGROUND)
            .map(|a| a.iter::<f32>().collect::<SmallVec<_>>());

        Some(Self {
            cache_key,
            shading_type: Arc::new(shading_type),
            color_space,
            clip_path: bbox.map(|r| r.to_path(0.1)),
            background,
            mesh_bounds,
        })
    }
}

impl Shading {
    /// Converts the colours under `intent`, as a shading of its own.
    pub(crate) fn set_intent(&mut self, intent: Option<RenderingIntent>) {
        let Some(intent) = intent else {
            return;
        };
        self.color_space = self.color_space.clone().with_intent(Some(intent));
        self.cache_key = hash128(&(self.cache_key, intent as u32));
    }
}

impl CacheKey for Shading {
    fn cache_key(&self) -> u128 {
        self.cache_key
    }
}

/// A triangle of a triangle-mesh shading.
#[derive(Clone, Debug)]
pub struct Triangle {
    /// The vertices of the triangle.
    pub vertices: [TriangleVertex; 3],
}

/// A triangle vertex.
#[derive(Clone, Debug)]
pub struct TriangleVertex {
    flag: u32,
    /// The position of the vertex.
    pub point: Point,
    /// The color components of the vertex.
    pub colors: ColorComponents,
}

/// A patch of a patch-mesh shading in tensor-product form (Coons patches are converted).
#[derive(Clone, Debug)]
pub struct Patch {
    /// The control points, indexed by column (`u`) and then by row (`v`).
    pub control_points: [[Point; 4]; 4],
    /// The colors at the corners, indexed by `u` and then by `v`.
    pub colors: [[ColorComponents; 2]; 2],
}

fn read_free_form_triangles(
    data: &[u8],
    bpf: u8,
    bp_cord: u8,
    bp_comp: u8,
    has_function: bool,
    decode: &[f32],
    mut triangles: Pieces<Triangle>,
) -> Option<(Pieces<Triangle>, Option<kurbo::Rect>)> {
    let mut bounds = None;

    let ([x_min, x_max, y_min, y_max], decode) = split_decode(decode)?;
    let more = 3 * outside(has_function, decode);
    let mut reader = BitReader::new(data);
    let helpers = InterpolationHelpers::new(bp_cord, bp_comp, x_min, x_max, y_min, y_max);

    let mut read_single = |reader: &mut BitReader<'_>| -> Option<TriangleVertex> {
        if gives_up(VERTEX_STEPS) {
            return None;
        }
        let vertex = helpers.read_triangle_vertex(reader, bpf, has_function, decode)?;
        extend_bounds(
            &mut bounds,
            kurbo::Rect::from_points(vertex.point, vertex.point),
        );
        Some(vertex)
    };

    let mut last: Option<[TriangleVertex; 3]> = None;

    while let Some(first) = read_single(&mut reader) {
        let vertices = match (first.flag, last.take()) {
            (0, _) => {
                // What is cut short is left out, and the rest drawn.
                let (Some(second), Some(third)) =
                    (read_single(&mut reader), read_single(&mut reader))
                else {
                    break;
                };
                [first, second, third]
            }
            (1, Some([_, b, c])) => [b, c, first],
            (2, Some([a, _, c])) => [a, c, first],
            (_, Some(vertices)) => vertices,
            // Goes on from no triangle: passed over, as in pdf.js.
            (_, None) => continue,
        };
        let vertices = last.insert(vertices);
        let [p0, p1, p2] = &*vertices;

        if p0.point.nearly_same(p1.point) || p1.point.nearly_same(p2.point) {
            continue;
        }

        let vertices = vertices.clone();
        if !triangles.push(Triangle { vertices }, more) {
            break;
        }
    }

    Some((triangles.finish(), bounds))
}

/// What reading a vertex counts for among the steps of functions.
const VERTEX_STEPS: usize = 64;

/// The bytes the colour of a vertex takes outside of it.
fn outside(has_function: bool, decode: &[f32]) -> usize {
    let components = if has_function { 1 } else { decode.len() / 2 };
    // As many as `ColorComponents` holds in itself.
    if components > 4 {
        components * size_of::<f32>()
    } else {
        0
    }
}

struct InterpolationHelpers {
    bp_coord: u8,
    bp_comp: u8,
    coord_max: f32,
    comp_max: f32,
    x_min: f32,
    x_max: f32,
    y_min: f32,
    y_max: f32,
}

impl InterpolationHelpers {
    fn new(bp_coord: u8, bp_comp: u8, x_min: f32, x_max: f32, y_min: f32, y_max: f32) -> Self {
        let coord_max = 2.0_f32.powi(bp_coord as i32) - 1.0;
        let comp_max = 2.0_f32.powi(bp_comp as i32) - 1.0;
        Self {
            bp_coord,
            bp_comp,
            coord_max,
            comp_max,
            x_min,
            x_max,
            y_min,
            y_max,
        }
    }

    fn interpolate_coord(&self, n: u32, d_min: f32, d_max: f32) -> f32 {
        interpolate(n as f32, 0.0, self.coord_max, d_min, d_max)
    }

    fn interpolate_comp(&self, n: u32, d_min: f32, d_max: f32) -> f32 {
        interpolate(n as f32, 0.0, self.comp_max, d_min, d_max)
    }

    fn read_point(&self, reader: &mut BitReader<'_>) -> Option<Point> {
        let x = self.interpolate_coord(reader.read(self.bp_coord)?, self.x_min, self.x_max);
        let y = self.interpolate_coord(reader.read(self.bp_coord)?, self.y_min, self.y_max);
        Some(Point::new(x as f64, y as f64))
    }

    fn read_colors(
        &self,
        reader: &mut BitReader<'_>,
        has_function: bool,
        decode: &[f32],
    ) -> Option<ColorComponents> {
        let mut colors = smallvec![];
        if has_function {
            colors.push(self.interpolate_comp(
                reader.read(self.bp_comp)?,
                *decode.first()?,
                *decode.get(1)?,
            ));
        } else {
            let num_components = decode.len() / 2;
            for (_, decode) in (0..num_components).zip(decode.as_chunks::<2>().0) {
                colors.push(self.interpolate_comp(
                    reader.read(self.bp_comp)?,
                    decode[0],
                    decode[1],
                ));
            }
        }
        Some(colors)
    }

    fn read_triangle_vertex(
        &self,
        reader: &mut BitReader<'_>,
        bpf: u8,
        has_function: bool,
        decode: &[f32],
    ) -> Option<TriangleVertex> {
        let flag = reader.read(bpf)? & FLAG_BITS;
        let point = self.read_point(reader)?;
        let colors = self.read_colors(reader, has_function, decode)?;
        reader.align();

        Some(TriangleVertex {
            flag,
            point,
            colors,
        })
    }
}

/// The bits of a flag that count, however wide it is.
const FLAG_BITS: u32 = 3;

fn split_decode(decode: &[f32]) -> Option<([f32; 4], &[f32])> {
    decode.split_first_chunk::<4>().map(|(a, b)| (*a, b))
}

fn read_lattice_triangles(
    data: &[u8],
    bp_cord: u8,
    bp_comp: u8,
    has_function: bool,
    vertices_per_row: u32,
    decode: &[f32],
    mut triangles: Pieces<Triangle>,
) -> Option<(Pieces<Triangle>, Option<kurbo::Rect>)> {
    if vertices_per_row < 2 {
        return None;
    }

    let mut bounds = None;

    let ([x_min, x_max, y_min, y_max], decode) = split_decode(decode)?;
    let more = outside(has_function, decode);
    let mut reader = BitReader::new(data);
    let helpers = InterpolationHelpers::new(bp_cord, bp_comp, x_min, x_max, y_min, y_max);

    let mut read_single = |reader: &mut BitReader<'_>| -> Option<TriangleVertex> {
        if gives_up(VERTEX_STEPS) {
            return None;
        }
        let point = helpers.read_point(reader)?;
        let colors = helpers.read_colors(reader, has_function, decode)?;
        reader.align();
        extend_bounds(&mut bounds, kurbo::Rect::from_points(point, point));

        Some(TriangleVertex {
            flag: 0,
            point,
            colors,
        })
    };

    let mut above: Vec<TriangleVertex> = vec![];

    'rows: loop {
        let mut row = vec![];

        for _ in 0..vertices_per_row {
            let Some(next) = read_single(&mut reader) else {
                break 'rows;
            };
            // The two rows held.
            let bytes = 2 * (row.len() + 1) * (size_of::<TriangleVertex>() + more);
            if !triangles.fits(bytes) {
                break 'rows;
            }

            row.push(next);
        }

        for (a, b) in above.windows(2).zip(row.windows(2)) {
            for vertices in [[&a[0], &b[0], &a[1]], [&b[1], &b[0], &a[1]]] {
                let vertices = vertices.map(TriangleVertex::clone);
                if !triangles.push(Triangle { vertices }, 3 * more) {
                    break 'rows;
                }
            }
        }

        above = row;
    }

    Some((triangles.finish(), bounds))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PatchKind {
    Coons,
    TensorProduct,
}

#[allow(clippy::too_many_arguments)]
fn read_patch_mesh(
    data: &[u8],
    bpf: u8,
    bp_coord: u8,
    bp_comp: u8,
    has_function: bool,
    decode: &[f32],
    kind: PatchKind,
    mut patches: Pieces<Patch>,
) -> Option<(Pieces<Patch>, Option<kurbo::Rect>)> {
    let control_points_count = match kind {
        PatchKind::Coons => 12,
        PatchKind::TensorProduct => 16,
    };
    let mut bounds = None;
    let ([x_min, x_max, y_min, y_max], decode) = split_decode(decode)?;
    let more = 4 * outside(has_function, decode);
    let mut reader = BitReader::new(data);
    let helpers = InterpolationHelpers::new(bp_coord, bp_comp, x_min, x_max, y_min, y_max);

    let read_colors = |reader: &mut BitReader<'_>| -> Option<ColorComponents> {
        helpers.read_colors(reader, has_function, decode)
    };

    let mut prev: Option<([Point; 16], [ColorComponents; 4])> = None;

    let mut read_single = |reader: &mut BitReader<'_>| -> Option<Patch> {
        if gives_up(16 * VERTEX_STEPS) {
            return None;
        }
        let flag = reader.read(bpf)? & FLAG_BITS;
        let mut control_points = [Point::ZERO; 16];
        let mut colors = [smallvec![], smallvec![], smallvec![], smallvec![]];

        match flag {
            0 => {
                for i in 0..control_points_count {
                    control_points[i] = helpers.read_point(reader)?;
                }

                for i in 0..4 {
                    colors[i] = read_colors(reader)?;
                }
            }
            _ => {
                let (prev_points, prev_colors) = prev.as_ref()?;

                copy_patch_control_points(flag, prev_points, &mut control_points);

                match flag {
                    1 => {
                        colors[0] = prev_colors[1].clone();
                        colors[1] = prev_colors[2].clone();
                    }
                    2 => {
                        colors[0] = prev_colors[2].clone();
                        colors[1] = prev_colors[3].clone();
                    }
                    _ => {
                        colors[0] = prev_colors[3].clone();
                        colors[1] = prev_colors[0].clone();
                    }
                }

                for i in 4..control_points_count {
                    control_points[i] = helpers.read_point(reader)?;
                }

                colors[2] = read_colors(reader)?;
                colors[3] = read_colors(reader)?;
            }
        }

        prev = Some((control_points, colors.clone()));
        Some(patch_from_stream(&control_points, colors, kind))
    };

    // A patch cut short is left out, and those before it are drawn.
    while let Some(patch) = read_single(&mut reader) {
        extend_bounds(
            &mut bounds,
            points_bbox(patch.control_points.as_flattened()),
        );
        if !patches.push(patch, more) {
            break;
        }
    }

    Some((patches.finish(), bounds))
}

const STREAM_ORDER: [[usize; 4]; 4] =
    [[0, 1, 2, 3], [11, 12, 13, 4], [10, 15, 14, 5], [9, 8, 7, 6]];

fn patch_from_stream(points: &[Point; 16], colors: [ColorComponents; 4], kind: PatchKind) -> Patch {
    let mut p = STREAM_ORDER.map(|column| column.map(|i| points[i]));

    if kind == PatchKind::Coons {
        let [p00, p01, p02, p03] = p[0].map(Point::to_vec2);
        let [p10, _, _, p13] = p[1].map(Point::to_vec2);
        let [p20, _, _, p23] = p[2].map(Point::to_vec2);
        let [p30, p31, p32, p33] = p[3].map(Point::to_vec2);

        p[1][1] = ((-4.0 * p00 + 6.0 * (p01 + p10) - 2.0 * (p03 + p30) + 3.0 * (p31 + p13) - p33)
            / 9.0)
            .to_point();
        p[1][2] = ((-4.0 * p03 + 6.0 * (p02 + p13) - 2.0 * (p00 + p33) + 3.0 * (p32 + p10) - p30)
            / 9.0)
            .to_point();
        p[2][1] = ((-4.0 * p30 + 6.0 * (p31 + p20) - 2.0 * (p33 + p00) + 3.0 * (p01 + p23) - p03)
            / 9.0)
            .to_point();
        p[2][2] = ((-4.0 * p33 + 6.0 * (p32 + p23) - 2.0 * (p30 + p03) + 3.0 * (p02 + p20) - p00)
            / 9.0)
            .to_point();
    }

    let [c0, c1, c2, c3] = colors;

    Patch {
        control_points: p,
        colors: [[c0, c1], [c3, c2]],
    }
}

fn copy_patch_control_points(
    flag: u32,
    prev_control_points: &[Point; 16],
    control_points: &mut [Point; 16],
) {
    match flag {
        1 => {
            control_points[0] = prev_control_points[3];
            control_points[1] = prev_control_points[4];
            control_points[2] = prev_control_points[5];
            control_points[3] = prev_control_points[6];
        }
        2 => {
            control_points[0] = prev_control_points[6];
            control_points[1] = prev_control_points[7];
            control_points[2] = prev_control_points[8];
            control_points[3] = prev_control_points[9];
        }
        3 => {
            control_points[0] = prev_control_points[9];
            control_points[1] = prev_control_points[10];
            control_points[2] = prev_control_points[11];
            control_points[3] = prev_control_points[0];
        }
        _ => {}
    }
}

/// A `BitsPer*` of a mesh. With 0 no point can be read, and the mesh is not
/// loaded rather than painted empty.
fn bits(dict: &Dict<'_>, key: &[u8]) -> Option<u8> {
    dict.get::<u8>(key).filter(|&bits| bits != 0)
}

fn read_function(dict: &Dict<'_>, color_space: &ColorSpace) -> Option<ShadingFunction> {
    if let Some(arr) = dict.get::<Array<'_>>(FUNCTION) {
        let arr = arr
            .iter::<Object<'_>>()
            .map(|o| Function::new(&o))
            .collect::<Option<Vec<_>>>()?;

        if arr.len() != color_space.num_components() as usize {
            return None;
        }

        if arr.iter().any(|f| f.num_outputs() != 1) {
            return None;
        }

        Some(ShadingFunction::Multiple(arr))
    } else if let Some(obj) = dict.get::<Object<'_>>(FUNCTION) {
        Some(ShadingFunction::Single(Function::new(&obj)?))
    } else {
        None
    }
}

fn extend_bounds(bounds: &mut Option<kurbo::Rect>, rect: kurbo::Rect) {
    *bounds = Some(bounds.map_or(rect, |bounds| bounds.union(rect)));
}

fn points_bbox(points: &[Point]) -> kurbo::Rect {
    points
        .iter()
        .fold(kurbo::Rect::from_points(points[0], points[0]), |bbox, p| {
            bbox.union_pt(*p)
        })
}

#[cfg(test)]
mod tests {
    use super::{Pieces, read_lattice_triangles};

    const DECODE: [f32; 6] = [0.0, 100.0, 0.0, 100.0, 0.0, 1.0];

    #[test]
    fn lattice_rejects_rows_of_fewer_than_two_vertices() {
        let room = || Pieces::new(&Default::default(), u64::MAX);
        assert!(read_lattice_triangles(&[], 8, 8, false, 0, &DECODE, room()).is_none());
        assert!(read_lattice_triangles(&[0; 3], 8, 8, false, 1, &DECODE, room()).is_none());
    }

    /// A row that never ends takes no more than the room there is.
    #[test]
    fn a_lattice_of_one_long_row_is_bounded() {
        let room = Pieces::new(&Default::default(), 10_000);
        let data = [0; 30_000];
        let (triangles, bounds) =
            read_lattice_triangles(&data, 8, 8, false, u32::MAX, &DECODE, room).unwrap();
        assert!(triangles.cut && triangles.is_empty());
        assert!(bounds.is_some());
    }
}
