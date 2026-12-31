//! Camera colour to linear sRGB: the DNG specification's mapping (chapter 6,
//! "Mapping Camera Color Space to CIE XYZ Space"), 3 by 3 matrices, and the
//! generic matrix of the families that carry none.

pub(super) type M3 = [[f64; 3]; 3];

pub(super) const IDENTITY: M3 = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

/// Camera RGB, white balanced, to linear sRGB, for the families whose files
/// hold no colour matrix. Rows add up to 1, so that grey stays grey; the
/// off-diagonal terms widen the gamut of a sensor's colour filters to sRGB's,
/// by about what DSLR matrices do.
pub(super) const GENERIC: M3 = [[1.8, -0.6, -0.2], [-0.3, 1.6, -0.3], [-0.1, -0.5, 1.6]];

/// XYZ (D50) to linear sRGB, the D50-adapted matrix of the sRGB primaries.
const XYZ_D50_TO_SRGB: M3 = [
    [3.1338561, -1.6168667, -0.4906146],
    [-0.9787684, 1.9161415, 0.0334540],
    [0.0719453, -0.2289914, 1.4052427],
];

/// The white of D50, as XYZ and as chromaticity.
const D50_XYZ: [f64; 3] = [0.9642, 1.0, 0.8251];
const D50_XY: [f64; 2] = [0.3457, 0.3585];

/// The Bradford cone response matrix.
const BRADFORD: M3 = [
    [0.8951, 0.2664, -0.1614],
    [-0.7502, 1.7135, 0.0367],
    [0.0389, -0.0685, 1.0296],
];

pub(super) fn mul(a: &M3, b: &M3) -> M3 {
    let mut r = [[0.0; 3]; 3];
    for (i, row) in r.iter_mut().enumerate() {
        for (j, v) in row.iter_mut().enumerate() {
            *v = (0..3).map(|k| a[i][k] * b[k][j]).sum();
        }
    }
    r
}

pub(super) fn apply(a: &M3, v: [f64; 3]) -> [f64; 3] {
    [0, 1, 2].map(|i| a[i][0] * v[0] + a[i][1] * v[1] + a[i][2] * v[2])
}

pub(super) fn diag(v: [f64; 3]) -> M3 {
    [[v[0], 0.0, 0.0], [0.0, v[1], 0.0], [0.0, 0.0, v[2]]]
}

/// The inverse, or `None` for a singular matrix.
pub(super) fn invert(a: &M3) -> Option<M3> {
    let c = |i: usize, j: usize| {
        let (i1, i2, j1, j2) = ((i + 1) % 3, (i + 2) % 3, (j + 1) % 3, (j + 2) % 3);
        a[i1][j1] * a[i2][j2] - a[i1][j2] * a[i2][j1]
    };
    let det = a[0][0] * c(0, 0) + a[0][1] * c(0, 1) + a[0][2] * c(0, 2);
    if !det.is_finite() || det.abs() < 1e-12 {
        return None;
    }
    let mut r = [[0.0; 3]; 3];
    for (i, row) in r.iter_mut().enumerate() {
        for (j, v) in row.iter_mut().enumerate() {
            *v = c(j, i) / det;
        }
    }
    Some(r)
}

fn xyz_of_xy(xy: [f64; 2]) -> [f64; 3] {
    [xy[0] / xy[1], 1.0, (1.0 - xy[0] - xy[1]) / xy[1]]
}

fn xy_of_xyz(v: [f64; 3]) -> Option<[f64; 2]> {
    let s = v[0] + v[1] + v[2];
    (s > 1e-9).then(|| [v[0] / s, v[1] / s])
}

/// McCamy's approximation of the correlated colour temperature of a
/// chromaticity, in kelvin.
fn cct(xy: [f64; 2]) -> f64 {
    let n = (xy[0] - 0.3320) / (0.1858 - xy[1]);
    (449.0 * n * n * n + 3525.0 * n * n + 6823.3 * n + 5520.33).clamp(1500.0, 25000.0)
}

/// The temperature of an Exif LightSource, which DNG's CalibrationIlluminant
/// uses.
pub(super) fn illuminant_kelvin(source: u32) -> f64 {
    match source {
        3 | 24 => 2850.0,
        17 => 2856.0,
        18 => 4874.0,
        19 => 6774.0,
        20 => 5503.0,
        21 => 6504.0,
        22 => 7504.0,
        23 => 5003.0,
        10 => 6500.0,
        11 => 7500.0,
        12 => 6400.0,
        13 => 5000.0,
        14 => 4200.0,
        15 => 3450.0,
        // Daylight, flash, fine weather, and anything unknown.
        _ => 5500.0,
    }
}

/// The colour data of a DNG, as its tags give it.
pub(super) struct Dng {
    /// ColorMatrix1 and 2 (XYZ to the camera), and the temperature of the
    /// illuminant each was made for.
    pub color: Vec<(M3, f64)>,
    /// ForwardMatrix1 and 2 (the camera, white balanced, to XYZ D50).
    pub forward: Vec<(M3, f64)>,
    /// AnalogBalance times CameraCalibration, one matrix for both.
    pub calibration: M3,
    /// AsShotNeutral, or `None` when the file gives a white point instead.
    pub neutral: Option<[f64; 3]>,
    pub white_xy: Option<[f64; 2]>,
}

/// Interpolates the matrices of two illuminants for a white at `kelvin`, in
/// inverse temperature, and stays at the end of the range past it.
fn pick(list: &[(M3, f64)], kelvin: f64) -> Option<M3> {
    let (first, rest) = list.split_first()?;
    let Some(second) = rest.first() else {
        return Some(first.0);
    };
    let (lo, hi) = if first.1 <= second.1 {
        (first, second)
    } else {
        (second, first)
    };
    let w = if kelvin <= lo.1 {
        1.0
    } else if kelvin >= hi.1 {
        0.0
    } else {
        (1.0 / kelvin - 1.0 / hi.1) / (1.0 / lo.1 - 1.0 / hi.1)
    };
    let mut r = [[0.0; 3]; 3];
    for (i, row) in r.iter_mut().enumerate() {
        for (j, v) in row.iter_mut().enumerate() {
            *v = w * lo.0[i][j] + (1.0 - w) * hi.0[i][j];
        }
    }
    Some(r)
}

/// The white balance multipliers and the matrix to linear sRGB of a DNG:
/// what a sample of the camera, multiplied by the first and clipped at 1, the
/// second turns into linear sRGB. `None` when the data cannot be mapped.
pub(super) fn dng_chain(d: &Dng) -> Option<([f64; 3], M3)> {
    // Camera values to the reference camera's.
    let calib = invert(&d.calibration)?;
    // The white's temperature, found by iteration when the camera's neutral is
    // known (the white depends on the matrix, and the matrix on the
    // temperature).
    let mut xy = d.white_xy.unwrap_or(D50_XY);
    if let (Some(n), false) = (d.neutral, d.color.is_empty()) {
        let refn = apply(&calib, n);
        for _ in 0..20 {
            let cm = pick(&d.color, cct(xy))?;
            let next = xy_of_xyz(apply(&invert(&cm)?, refn))?;
            let done = (next[0] - xy[0]).abs() + (next[1] - xy[1]).abs() < 1e-5;
            xy = next;
            if done {
                break;
            }
        }
    }
    let kelvin = cct(xy);
    // The camera's neutral: what a grey gives, as the camera records it.
    let neutral = match (d.neutral, d.white_xy) {
        (Some(n), _) => n,
        (None, Some(xy)) if !d.color.is_empty() => {
            let cm = mul(&d.calibration, &pick(&d.color, kelvin)?);
            let n = apply(&cm, xyz_of_xy(xy));
            n.map(|v| v / n[0].max(n[1]).max(n[2]))
        }
        _ => [1.0; 3],
    };
    if neutral.iter().any(|&v| v.is_nan() || v <= 1e-6) {
        return None;
    }
    let refn = apply(&calib, neutral);
    // The camera's values to XYZ D50.
    let to_xyz: M3 = if !d.forward.is_empty() {
        // The forward matrix maps white balanced reference values to XYZ D50.
        let fm = pick(&d.forward, kelvin)?;
        mul(&mul(&fm, &diag(refn.map(|v| 1.0 / v))), &calib)
    } else {
        let cm = invert(&pick(&d.color, kelvin)?)?;
        let adapt = bradford(xy_of_xyz(apply(&cm, refn))?)?;
        mul(&mul(&adapt, &cm), &calib)
    };
    // The balance multiplies the camera's values by 1 / neutral (scaled so that
    // the least is 1); the matrix then takes its place in the chain.
    let big = neutral[0].max(neutral[1]).max(neutral[2]);
    let matrix = mul(&mul(&XYZ_D50_TO_SRGB, &to_xyz), &diag(neutral));
    Some((neutral.map(|v| big / v), matrix.map(|r| r.map(|v| v / big))))
}

/// The Bradford adaptation from a white of this chromaticity to D50.
fn bradford(from: [f64; 2]) -> Option<M3> {
    let cone = |w: [f64; 3]| apply(&BRADFORD, w);
    let (src, dst) = (cone(xyz_of_xy(from)), cone(D50_XYZ));
    let scale = diag([dst[0] / src[0], dst[1] / src[1], dst[2] / src[2]]);
    Some(mul(&mul(&invert(&BRADFORD)?, &scale), &BRADFORD))
}
