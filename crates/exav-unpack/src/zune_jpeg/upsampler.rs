/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! Up-sampling routines
//!
//! The main upsampling method is a bi-linear interpolation or a "triangle
//! filter " or libjpeg turbo `fancy_upsampling` which is a good compromise
//! between speed and visual quality
//!
//! # The filter
//! Each output pixel is made from `(3*A+B)/4` where A is the original
//! pixel closer to the output and B is the one further.
//!
//! ```text
//!+---+---+
//! | A | B |
//! +---+---+
//! +-+-+-+-+
//! | |P| | |
//! +-+-+-+-+
//! ```
//!
//! # Horizontal vertical downsampling/chroma quartering.
//!
//! Keep vertical weighted sums at full precision through horizontal filtering.
//! Apply the native alternating rounding biases only at the final output.

use crate::zune_jpeg::components::UpSampler;
use crate::zune_jpeg::fingerprint::{self, Rounding};

pub(super) mod scalar;

pub fn choose_horizontal_samp_function(rounding: Rounding) -> UpSampler {
    match rounding {
        Rounding::Libjpeg => scalar::upsample_horizontal,
        Rounding::Fingerprint => fingerprint::upsample_horizontal
    }
}

pub fn choose_hv_samp_function(rounding: Rounding) -> UpSampler {
    match rounding {
        Rounding::Libjpeg => scalar::upsample_hv,
        Rounding::Fingerprint => fingerprint::upsample_hv
    }
}

pub fn choose_v_samp_function(rounding: Rounding) -> UpSampler {
    match rounding {
        Rounding::Libjpeg => scalar::upsample_vertical,
        Rounding::Fingerprint => fingerprint::upsample_vertical
    }
}

/// Upsample nothing
pub fn upsample_no_op(
    _input: &[i16], _in_ref: &[i16], _in_near: &[i16], _scratch_space: &mut [i16],
    _output: &mut [i16],
) {
}

pub fn generic_sampler() -> UpSampler {
    scalar::upsample_generic
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_fancy_upsampling_rounding() {
        let mut horizontal = [0; 6];
        scalar::upsample_horizontal(&[2, 0, 2], &[], &[], &mut [], &mut horizontal);
        assert_eq!(horizontal, [2, 2, 0, 1, 1, 2]);

        let mut vertical = [0; 6];
        scalar::upsample_vertical(&[0, 1, 2], &[2, 0, 0], &[2, 0, 0], &mut [], &mut vertical);
        assert_eq!(vertical, [0, 1, 1, 1, 1, 2]);

        let mut hv = [0; 12];
        scalar::upsample_hv(&[2, 0, 2], &[0, 2, 0], &[1, 1, 1], &mut [0; 6], &mut hv);
        assert_eq!(hv, [2, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 2]);
    }

    #[test]
    fn partial_mcu_rgb_matches_native() {
        // A 14x10 4:2:0 image with AC chroma in the partial right/bottom MCU.
        // The RGB hash is the native JDCT_ISLOW + fancy-upsampling result.
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xdb, 0x00, 0x43, 0x00];
        jpeg.extend_from_slice(&[1; 64]);
        jpeg.extend_from_slice(&[
            0xff, 0xc0, 0x00, 0x11, 0x08, 0x00, 0x0a, 0x00, 0x0e, 0x03, 0x01, 0x22, 0x00, 0x02,
            0x11, 0x00, 0x03, 0x11, 0x00, 0xff, 0xc4, 0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
            0xc4, 0x00, 0x16, 0x10, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x15, 0xff, 0xda, 0x00, 0x0c, 0x03,
            0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x3f, 0x00, 0x00, 0x5f, 0x37, 0xdf, 0xff,
            0xd9
        ]);
        let mut decoder = crate::zune_jpeg::JpegDecoder::new(zune_core::bytestream::ZCursor::new(&jpeg));
        let pixels = decoder.decode().unwrap();
        assert_eq!(pixels.len(), 14 * 10 * 3);
        let hash = pixels.iter().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100_0000_01b3)
        });
        assert_eq!(hash, 0x17be_0800_0e74_5511);
    }
}
