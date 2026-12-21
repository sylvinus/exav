//! `image` 0.25.9's Lanczos3 `imageops::resize` of an 8-bit grey image, from
//! `src/imageops/sample.rs` (`vertical_sample`, `horizontal_sample`), giving
//! the same bytes. The crate keeps four f32 channels and walks a column at a
//! time; a grey image needs one channel, and here the inner loops run over
//! contiguous rows.
//!
//! What is kept from the crate, because a change in any of it changes a grey
//! level and so a hash bit: the kernel and its f32 operations, the source span
//! of each output position and its clamping, the weights divided by their sum,
//! the vertical pass first (into f32, not rounded) and then the horizontal
//! one, every sum accumulated tap by tap from 0.0 in the order of the source
//! pixels with a separate multiply and add (no fused multiply-add, which Rust
//! does not emit on its own), and the clamp to 0..=255 and the rounding half
//! away from zero at the end. `image` is MIT OR Apache-2.0, used under the MIT
//! License (`LICENSE-image`).

use std::f32::consts::PI;

/// The kernel's support, in output pixels.
const SUPPORT: f32 = 3.0;

fn sinc(t: f32) -> f32 {
    let a = t * PI;
    if t == 0.0 { 1.0 } else { a.sin() / a }
}

fn kernel(x: f32) -> f32 {
    if x.abs() < SUPPORT {
        sinc(x) * sinc(x / SUPPORT)
    } else {
        0.0
    }
}

/// The weights of output position `out` of `new_len`, from a source of `len`,
/// put in `ws` (cleared first); returns the first source index they apply to.
/// One position at a time, as the crate does: all of them together are
/// several times the image for a very long line.
fn weights(len: u32, new_len: u32, out: u32, ws: &mut Vec<f32>) -> usize {
    let ratio = len as f32 / new_len as f32;
    let sratio = if ratio < 1.0 { 1.0 } else { ratio };
    let src_support = SUPPORT * sratio;
    let input = (out as f32 + 0.5) * ratio;
    let left = ((input - src_support).floor() as i64).clamp(0, i64::from(len) - 1) as u32;
    let right = ((input + src_support).ceil() as i64).clamp(i64::from(left) + 1, i64::from(len));
    let input = input - 0.5;
    ws.clear();
    let mut sum = 0.0f32;
    for i in left..right as u32 {
        let w = kernel((i as f32 - input) / sratio);
        ws.push(w);
        sum += w;
    }
    for w in ws.iter_mut() {
        *w /= sum;
    }
    left as usize
}

/// The bytes [`resize_lanczos3`] allocates: `tmp`, the weights of the longer
/// axis (a `Vec<f32>` grown by pushes, so up to twice its length) and the
/// output.
pub(crate) fn resize_bytes(w: u64, h: u64, side: u64) -> u64 {
    let tmp = w.saturating_mul(side).saturating_mul(4);
    let ws = crate::taps(w, side, 3)
        .max(crate::taps(h, side, 3))
        .saturating_mul(8);
    tmp.saturating_add(ws).saturating_add(side * side)
}

/// `grey` is `w * h` bytes, row-major, both over 0. Returns `side * side`
/// bytes, as `resize_exact(side, side, Lanczos3)` gives for a size that is
/// not already `side` by `side`.
pub(crate) fn resize_lanczos3(grey: &[u8], w: u32, h: u32, side: u32) -> Vec<u8> {
    let (wu, su) = (w as usize, side as usize);
    let mut ws = Vec::new();
    // The vertical pass: `tmp` row `outy` is the source rows weighted.
    let mut tmp = vec![0.0f32; su * wu];
    for (outy, acc) in tmp.chunks_exact_mut(wu).enumerate() {
        let left = weights(h, side, outy as u32, &mut ws);
        for (i, &wt) in ws.iter().enumerate() {
            let row = &grey[(left + i) * wu..(left + i + 1) * wu];
            for (a, &p) in acc.iter_mut().zip(row) {
                *a += f32::from(p) * wt;
            }
        }
    }
    // The horizontal pass.
    let mut out = vec![0u8; su * su];
    for outx in 0..su {
        let left = weights(w, side, outx as u32, &mut ws);
        for (y, o) in out.chunks_exact_mut(su).enumerate() {
            let src = &tmp[y * wu + left..y * wu + left + ws.len()];
            let mut acc = 0.0f32;
            for (&v, &wt) in src.iter().zip(&ws) {
                acc += v * wt;
            }
            o[outx] = acc.clamp(0.0, 255.0).round() as u8;
        }
    }
    out
}
