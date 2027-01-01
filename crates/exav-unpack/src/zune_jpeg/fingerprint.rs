/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! The arithmetic of zune-jpeg 0.5.15, which picture hashes are made with.
//!
//! Later versions compute the same pixels as libjpeg. That moves samples by up
//! to 4 and with them some perceptual hashes, so the hash keeps the old
//! inverse DCT, upsampling and colour conversion. The functions are those of
//! 0.5.15, unchanged but for the colour conversion, which was written twice.

use zune_core::colorspace::ColorSpace;

use crate::zune_jpeg::decoder::ColorConvert16Ptr;
use crate::zune_jpeg::idct::scalar::idct_int_1x1;

/// How samples are rounded from the coefficients to the pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rounding {
    /// As libjpeg does.
    #[default]
    Libjpeg,
    /// As zune-jpeg 0.5.15 did, for picture hashes; damaged data is read as the
    /// decoder in libclamav (0.5.8) reads it.
    Fingerprint
}

const SCALE_BITS: i32 = 512 + 65536 + (128 << 17);

#[inline(always)]
fn wa(a: i32, b: i32) -> i32 {
    a.wrapping_add(b)
}

#[inline(always)]
fn ws(a: i32, b: i32) -> i32 {
    a.wrapping_sub(b)
}

#[inline(always)]
fn wm(a: i32, b: i32) -> i32 {
    a.wrapping_mul(b)
}

/// Multiply a number by 4096
#[inline]
fn fsh(x: i32) -> i32 {
    x << 12
}

/// Clamp values between 0 and 255
#[inline]
fn clamp(a: i32) -> i16 {
    a.clamp(0, 255) as i16
}

pub fn idct_int(in_vector: &mut [i32; 64], out_vector: &mut [i16], stride: usize) {
    if in_vector[1..] == [0_i32; 63] {
        return idct_int_1x1(in_vector, out_vector, stride);
    }

    // vertical pass
    for ptr in 0..8 {
        let p2 = in_vector[ptr + 16];
        let p3 = in_vector[ptr + 48];

        let p1 = wm(wa(p2, p3), 2217);

        let t2 = wa(p1, wm(p3, -7567));
        let t3 = wa(p1, wm(p2, 3135));

        let p2 = in_vector[ptr];
        let p3 = in_vector[32 + ptr];

        let t0 = fsh(wa(p2, p3));
        let t1 = fsh(ws(p2, p3));

        let x0 = wa(wa(t0, t3), 512);
        let x3 = wa(ws(t0, t3), 512);
        let x1 = wa(wa(t1, t2), 512);
        let x2 = wa(ws(t1, t2), 512);

        let odd = [
            in_vector[ptr + 56],
            in_vector[ptr + 40],
            in_vector[ptr + 24],
            in_vector[ptr + 8]
        ];
        let [t0, t1, t2, t3] = odd_part(odd);

        in_vector[ptr] = wa(x0, t3) >> 10;
        in_vector[ptr + 8] = wa(x1, t2) >> 10;
        in_vector[ptr + 16] = wa(x2, t1) >> 10;
        in_vector[ptr + 24] = wa(x3, t0) >> 10;
        in_vector[ptr + 32] = ws(x3, t0) >> 10;
        in_vector[ptr + 40] = ws(x2, t1) >> 10;
        in_vector[ptr + 48] = ws(x1, t2) >> 10;
        in_vector[ptr + 56] = ws(x0, t3) >> 10;
    }

    // horizontal pass
    for (row, line) in in_vector.chunks_exact(8).enumerate() {
        let p2 = line[2];
        let p3 = line[6];

        let p1 = wm(wa(p2, p3), 2217);
        let t2 = wa(p1, wm(p3, -7567));
        let t3 = wa(p1, wm(p2, 3135));

        let t0 = fsh(wa(line[0], line[4]));
        let t1 = fsh(ws(line[0], line[4]));

        let x0 = wa(wa(t0, t3), SCALE_BITS);
        let x3 = wa(ws(t0, t3), SCALE_BITS);
        let x1 = wa(wa(t1, t2), SCALE_BITS);
        let x2 = wa(ws(t1, t2), SCALE_BITS);

        let odd = odd_part([line[7], line[5], line[3], line[1]]);
        write_row(out_vector, row, stride, [x0, x1, x2, x3], odd);
    }
}

#[inline(always)]
fn odd_part([t0, t1, t2, t3]: [i32; 4]) -> [i32; 4] {
    let p3 = wa(t0, t2);
    let p4 = wa(t1, t3);
    let p1 = wa(t0, t3);
    let p2 = wa(t1, t2);
    let p5 = wm(wa(p3, p4), 4816);

    let t0 = wm(t0, 1223);
    let t1 = wm(t1, 8410);
    let t2 = wm(t2, 12586);
    let t3 = wm(t3, 6149);

    let p1 = wa(p5, wm(p1, -3685));
    let p2 = wa(p5, wm(p2, -10497));
    let p3 = wm(p3, -8034);
    let p4 = wm(p4, -1597);

    [
        wa(t0, wa(p1, p3)),
        wa(t1, wa(p2, p4)),
        wa(t2, wa(p2, p3)),
        wa(t3, wa(p1, p4))
    ]
}

#[inline(always)]
fn write_row(
    out_vector: &mut [i16], row: usize, stride: usize, [x0, x1, x2, x3]: [i32; 4],
    [t0, t1, t2, t3]: [i32; 4]
) {
    // A row past the end of a broken picture's buffer is dropped.
    let pos = row * stride;
    if let Some(out) = out_vector.get_mut(pos..pos + 8) {
        out.copy_from_slice(&[
            clamp(wa(x0, t3) >> 17),
            clamp(wa(x1, t2) >> 17),
            clamp(wa(x2, t1) >> 17),
            clamp(wa(x3, t0) >> 17),
            clamp(ws(x3, t0) >> 17),
            clamp(ws(x2, t1) >> 17),
            clamp(ws(x1, t2) >> 17),
            clamp(ws(x0, t3) >> 17)
        ]);
    }
}

/// IDCT assuming only the upper 4x4 is filled.
pub fn idct4x4(in_vector: &mut [i32; 64], out_vector: &mut [i16], stride: usize) {
    // vertical pass
    for ptr in 0..4 {
        let i0 = wa(fsh(in_vector[ptr]), 512);
        let i2 = in_vector[ptr + 16];

        let p1 = wm(i2, 2217);
        let p3 = wm(i2, 5352);

        let x0 = wa(i0, p3);
        let x1 = wa(i0, p1);
        let x2 = ws(i0, p1);
        let x3 = ws(i0, p3);

        let [t0, t1, t2, t3] = odd_part_4x4(in_vector[ptr + 24], in_vector[ptr + 8]);

        in_vector[ptr] = wa(x0, t3) >> 10;
        in_vector[ptr + 8] = wa(x1, t2) >> 10;
        in_vector[ptr + 16] = wa(x2, t1) >> 10;
        in_vector[ptr + 24] = wa(x3, t0) >> 10;
        in_vector[ptr + 32] = ws(x3, t0) >> 10;
        in_vector[ptr + 40] = ws(x2, t1) >> 10;
        in_vector[ptr + 48] = ws(x1, t2) >> 10;
        in_vector[ptr + 56] = ws(x0, t3) >> 10;
    }

    // horizontal pass
    for (row, line) in in_vector.chunks_exact(8).enumerate() {
        let t0 = wa(fsh(line[0]), SCALE_BITS);
        let t2 = wm(line[2], 2217);
        let t3 = wm(line[2], 5352);

        let even = [wa(t0, t3), wa(t0, t2), ws(t0, t2), ws(t0, t3)];
        let odd = odd_part_4x4(line[3], line[1]);
        write_row(out_vector, row, stride, even, odd);
    }

    // The caller reuses the block and expects zeros outside the upper 4x4.
    in_vector[32..36].fill(0);
    in_vector[40..44].fill(0);
    in_vector[48..52].fill(0);
    in_vector[56..60].fill(0);
}

#[inline(always)]
fn odd_part_4x4(third: i32, first: i32) -> [i32; 4] {
    let p5 = wm(wa(third, first), 4816);

    let p1 = wa(p5, wm(first, -3685));
    let p2 = wa(p5, wm(third, -10497));

    let t3 = wa(p5, wm(first, 867));
    let t2 = wa(p5, wm(third, -5945));

    let t1 = wa(p2, wm(first, -1597));
    let t0 = wa(p1, wm(third, -8034));
    [t0, t1, t2, t3]
}

pub fn upsample_horizontal(
    input: &[i16], _ref: &[i16], _in_near: &[i16], _scratch: &mut [i16], output: &mut [i16]
) {
    super::upsampler::scalar::upsample_horizontal_filtered::<2, 2, 2>(input, output);
}

pub fn upsample_vertical(
    input: &[i16], in_near: &[i16], in_far: &[i16], _scratch_space: &mut [i16], output: &mut [i16]
) {
    assert_eq!(input.len() * 2, output.len());
    assert_eq!(in_near.len(), input.len());
    assert_eq!(in_far.len(), input.len());

    let (out_top, out_bottom) = output.split_at_mut(input.len());

    for ((near, far), x) in input.iter().zip(in_near).zip(out_top) {
        *x = (3 * near + 2 + far) >> 2;
    }
    for ((near, far), x) in input.iter().zip(in_far).zip(out_bottom) {
        *x = (3 * near + 2 + far) >> 2;
    }
}

pub fn upsample_hv(
    input: &[i16], in_near: &[i16], in_far: &[i16], scratch_space: &mut [i16], output: &mut [i16]
) {
    assert_eq!(input.len() * 4, output.len());
    let scratch_space = &mut scratch_space[..input.len() * 2];

    upsample_vertical(input, in_near, in_far, &mut [], scratch_space);

    let (near, far) = scratch_space.split_at(input.len());
    let (out_top, out_bottom) = output.split_at_mut(input.len() * 2);
    upsample_horizontal(near, &[], &[], &mut [], out_top);
    upsample_horizontal(far, &[], &[], &mut [], out_bottom);
}

// Bt.601 full range inverse coefficients with 14 bits of precision.
const Y_CF: i32 = 16384;
const CR_CF: i32 = 22970;
const CB_CF: i32 = 29032;
const C_G_CR_COEF_1: i32 = -11700;
const C_G_CB_COEF_2: i32 = -5638;
const YUV_PREC: i32 = 14;
// Floating equivalent 0.499(9).
const YUV_RND: i32 = (1 << (YUV_PREC - 1)) - 1;

/// `N` bytes a pixel, blue first when `BGR`.
fn ycbcr_inner_16<const N: usize, const BGR: bool>(
    y: &[i16; 16], cb: &[i16; 16], cr: &[i16; 16], output: &mut [u8], pos: &mut usize
) {
    let out = &mut output[*pos..*pos + 16 * N];
    for ((&y, (cb, cr)), out) in y.iter().zip(cb.iter().zip(cr)).zip(out.chunks_exact_mut(N)) {
        let cr = i32::from(cr - 128);
        let cb = i32::from(cb - 128);

        let y0 = i32::from(y) * Y_CF + YUV_RND;

        let r = ((y0 + cr * CR_CF) >> YUV_PREC).clamp(0, 255) as u8;
        let g = ((y0 + cr * C_G_CR_COEF_1 + cb * C_G_CB_COEF_2) >> YUV_PREC).clamp(0, 255) as u8;
        let b = ((y0 + cb * CB_CF) >> YUV_PREC).clamp(0, 255) as u8;

        (out[0], out[1], out[2]) = if BGR { (b, g, r) } else { (r, g, b) };
        if N == 4 {
            out[3] = 255;
        }
    }
    *pos += 16 * N;
}

pub(crate) fn ycbcr_to_rgb_convert_func(type_need: ColorSpace) -> Option<ColorConvert16Ptr> {
    match type_need {
        ColorSpace::RGB => Some(ycbcr_inner_16::<3, false>),
        ColorSpace::RGBA => Some(ycbcr_inner_16::<4, false>),
        ColorSpace::BGR => Some(ycbcr_inner_16::<3, true>),
        ColorSpace::BGRA => Some(ycbcr_inner_16::<4, true>),
        _ => None
    }
}
