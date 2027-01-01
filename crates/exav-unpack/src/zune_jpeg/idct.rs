/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! Routines for IDCT

use crate::zune_jpeg::decoder::IDCTPtr;
use crate::zune_jpeg::fingerprint::{self, Rounding};

// Match libjpeg's JDCT_ISLOW: 13-bit constants and two fractional bits
// between passes. Round once per pass; the final bias also level-shifts by 128.
const CONST_BITS: i32 = 13;
const PASS1_SHIFT: i32 = CONST_BITS - 2;
const PASS1_ROUND: i32 = 1 << (PASS1_SHIFT - 1);
const OUTPUT_SHIFT: i32 = CONST_BITS + 2 + 3;
const SCALE_BITS: i32 = (1 << (OUTPUT_SHIFT - 1)) + (128 << OUTPUT_SHIFT);

pub mod scalar;
mod scaled_basis;

/// Choose an appropriate IDCT function
pub fn choose_idct_func(rounding: Rounding) -> IDCTPtr {
    match rounding {
        Rounding::Libjpeg => scalar::idct_int,
        Rounding::Fingerprint => fingerprint::idct_int
    }
}

/// Choose a function to implement 4x4 IDCT.
///
/// These functions get the same input but have an extra contract: Only the first 4x4 block of
/// coefficients are non-zero. All other entries are zeroed.
///
/// **The callee must uphold that contract on return**
pub fn choose_idct_4x4_func(rounding: Rounding) -> IDCTPtr {
    match rounding {
        Rounding::Libjpeg => scalar::idct4x4,
        Rounding::Fingerprint => fingerprint::idct4x4
    }
}

#[cfg(test)]
mod tests {
    use super::scalar::{idct4x4, idct_int, idct_int_1x1};
    use super::*;

    fn check_idct(input: [i32; 64], expected: [i16; 64], reduced: bool) {
        const STRIDE: usize = 13;
        let mut functions: Vec<(&str, IDCTPtr)> = vec![("full", idct_int)];
        if reduced {
            functions.push(("4x4", idct4x4));
        }
        if input[1..].iter().all(|&coefficient| coefficient == 0) {
            functions.push(("DC only", idct_int_1x1));
        }
        for (name, function) in functions {
            let mut coefficients = input;
            let mut output = [-1; 8 * STRIDE];
            function(&mut coefficients, &mut output, STRIDE);
            for (row, expected) in output.chunks_exact(STRIDE).zip(expected.chunks_exact(8)) {
                assert_eq!(&row[..8], expected, "{name}");
                assert_eq!(&row[8..], &[-1; STRIDE - 8], "{name} overwrote padding");
            }
            if name == "4x4" {
                for (index, coefficient) in coefficients.iter().enumerate() {
                    if index / 8 >= 4 || index % 8 >= 4 {
                        assert_eq!(*coefficient, 0, "{name} violated the 4x4 contract");
                    }
                }
            }
        }
    }

    #[test]
    fn islow_rounding() {
        // Golden samples from libjpeg's jidctint.c, with unit quantization.
        let mut coefficients = [0; 64];
        coefficients[9] = -255;
        #[rustfmt::skip]
        let expected = [
            67, 76, 93, 116, 140, 163, 180, 189,
            76, 84, 99, 118, 138, 157, 172, 180,
            93, 99, 108, 121, 135, 148, 157, 163,
            116, 118, 121, 126, 130, 135, 138, 140,
            140, 138, 135, 130, 126, 121, 118, 116,
            163, 157, 148, 135, 121, 108, 99, 93,
            180, 172, 157, 138, 118, 99, 84, 76,
            189, 180, 163, 140, 116, 93, 76, 67,
        ];
        check_idct(coefficients, expected, true);
    }

    #[test]
    fn dc_rounding_and_extremes() {
        for dc in [-2048, -1024, -1023, -4, -1, 0, 3, 4, 1015, 1016, 1023, 2047] {
            let mut coefficients = [0; 64];
            coefficients[0] = dc;
            let sample = (((dc + 4) >> 3) + 128).clamp(0, 255) as i16;
            check_idct(coefficients, [sample; 64], true);
        }
    }

    #[test]
    fn reduced_transform_matches_the_full_one() {
        let mut state = 0x1234_5678_u32;
        for _ in 0..256 {
            let mut coefficients = [0; 64];
            for (index, coefficient) in coefficients.iter_mut().enumerate() {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if index / 8 < 4 && index % 8 < 4 {
                    *coefficient = (state >> 16) as i32 - 32768;
                }
            }
            let mut expected = [0; 64];
            idct_int(&mut coefficients.clone(), &mut expected, 8);
            check_idct(coefficients, expected, true);
        }
    }
}
