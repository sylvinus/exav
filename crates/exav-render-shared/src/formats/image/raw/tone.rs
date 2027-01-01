//! The tones of a developed picture: the exposure a DNG states, its
//! `ProfileToneCurve` or the standard curve, then sRGB's transfer curve.

use super::develop::gamma;

/// Where the highlight roll-off of a negative exposure starts.
const KNEE: f32 = 0.25;

/// A linear value under an exposure of `gain`. A positive one clips at 1. A
/// negative one scales the values under [`KNEE`] and bends those above so
/// that 1 stays 1: a clipped highlight stays white, not grey.
fn expose(v: f32, gain: f32) -> f32 {
    if gain >= 1.0 {
        return (v * gain).min(1.0);
    }
    if v <= KNEE {
        return gain * v;
    }
    let over = (v - KNEE) / (1.0 - KNEE);
    (gain * v + (1.0 - gain) * over * over).min(1.0)
}

/// Points of a tone curve at most.
pub(super) const MAX_POINTS: usize = 4096;

/// The `ProfileToneCurve` of `values`, pairs of input and output, as 65536
/// entries of a natural cubic spline through them. `None` for what is not a
/// curve from 0 to 1 with inputs that increase.
pub(super) fn curve(values: &[f64]) -> Option<Vec<f32>> {
    if values.len() < 4 || !values.len().is_multiple_of(2) || values.len() > 2 * MAX_POINTS {
        return None;
    }
    let (x, y): (Vec<f64>, Vec<f64>) = values
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| (p[0], p[1]))
        .unzip();
    let n = x.len();
    let inside = |v: &f64| (0.0..=1.0).contains(v);
    if !x.iter().chain(&y).all(inside) || !x.windows(2).all(|w| w[0] < w[1]) {
        return None;
    }
    // The second derivatives, 0 at both ends (the tridiagonal system of a
    // natural spline).
    let mut second = vec![0.0; n];
    let mut above = vec![0.0; n];
    for i in 1..n - 1 {
        let (left, right) = (x[i] - x[i - 1], x[i + 1] - x[i]);
        let diagonal = 2.0 * (left + right) - left * above[i - 1];
        let slopes = (y[i + 1] - y[i]) / right - (y[i] - y[i - 1]) / left;
        above[i] = right / diagonal;
        second[i] = (6.0 * slopes - left * second[i - 1]) / diagonal;
    }
    for i in (1..n - 1).rev() {
        second[i] -= above[i] * second[i + 1];
    }
    let mut segment = 0;
    Some(
        (0..=u16::MAX)
            .map(|v| {
                let t = (f64::from(v) / 65535.0).clamp(x[0], x[n - 1]);
                while segment < n - 2 && t > x[segment + 1] {
                    segment += 1;
                }
                let h = x[segment + 1] - x[segment];
                let b = (t - x[segment]) / h;
                let a = 1.0 - b;
                let s = a * y[segment]
                    + b * y[segment + 1]
                    + ((a * a * a - a) * second[segment] + (b * b * b - b) * second[segment + 1])
                        * h
                        * h
                        / 6.0;
                s.clamp(0.0, 1.0) as f32
            })
            .collect(),
    )
}

fn byte(linear: f32) -> u8 {
    (gamma(linear) * 255.0 + 0.5) as u8
}

/// The contrast curve of a picture whose file states none, as the pairs of a
/// `ProfileToneCurve`: darker shadows, lighter middle tones, on linear values.
pub(super) const STANDARD: [f64; 14] = [
    0.0, 0.0, 0.01, 0.008, 0.05, 0.072, 0.18, 0.30, 0.45, 0.68, 0.75, 0.91, 1.0, 1.0,
];

/// 8-bit sRGB pixels of linear RGB ones (65535 is 1), exposed by `gain` and
/// then taken through `stated`, the file's curve, or [`STANDARD`]. The curve
/// is applied to the largest and the smallest of a pixel, and the middle keeps
/// its place between them, so that hues hold.
pub(super) fn render(linear: &[u16], gain: f32, stated: Option<&[f32]>) -> Vec<u8> {
    let standard = match stated {
        Some(_) => None,
        None => curve(&STANDARD),
    };
    let curve = stated.or(standard.as_deref()).expect("STANDARD is a curve");
    let exposed = |v: u16| expose(f32::from(v) / 65535.0, gain);
    let table: Vec<u16> = (0..=u16::MAX)
        .map(|v| (exposed(v) * 65535.0 + 0.5) as u16)
        .collect();
    let encode: Vec<u8> = (0..=u16::MAX)
        .map(|v| byte(f32::from(v) / 65535.0))
        .collect();
    let encoded = |v: f32| encode[(v * 65535.0 + 0.5) as usize & 0xFFFF];
    let mut out = Vec::with_capacity(linear.len());
    for px in linear.as_chunks::<3>().0 {
        let p = px.map(|v| table[usize::from(v)]);
        let (lo, hi) = (p[0].min(p[1]).min(p[2]), p[0].max(p[1]).max(p[2]));
        let (low, high) = (curve[usize::from(lo)], curve[usize::from(hi)]);
        out.extend(p.map(|v| {
            if hi == lo {
                return encoded(high);
            }
            encoded(low + (high - low) * f32::from(v - lo) / f32::from(hi - lo))
        }));
    }
    out
}
