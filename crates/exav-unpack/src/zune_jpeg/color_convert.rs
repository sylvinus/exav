/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! Color space conversion routines
//!
//! This files exposes functions to convert one colorspace to another in a jpeg
//! image
//!
//! Currently supported conversions are
//!
//! - `YCbCr` to `RGB,RGBA,GRAYSCALE,RGBX`.

pub use scalar::ycbcr_to_grayscale;
use zune_core::colorspace::ColorSpace;

use crate::zune_jpeg::decoder::ColorConvert16Ptr;
use crate::zune_jpeg::fingerprint::{self, Rounding};

mod scalar;

pub(crate) type ColorConvertRowPtr = fn(&[i16], &[i16], &[i16], &mut [u8], usize);

/// The conversion of a whole row; the fingerprint has none and goes by blocks of 16.
pub(crate) fn choose_ycbcr_to_rgb_row_func(
    type_need: ColorSpace, rounding: Rounding
) -> Option<ColorConvertRowPtr> {
    if rounding == Rounding::Fingerprint {
        return None;
    }
    match type_need {
        ColorSpace::RGB => Some(scalar::ycbcr_to_rgb_row_scalar::<3, false>),
        ColorSpace::RGBA => Some(scalar::ycbcr_to_rgb_row_scalar::<4, false>),
        ColorSpace::BGR => Some(scalar::ycbcr_to_rgb_row_scalar::<3, true>),
        ColorSpace::BGRA => Some(scalar::ycbcr_to_rgb_row_scalar::<4, true>),
        _ => None
    }
}

pub(crate) fn choose_ycbcr_to_rgb_convert_func(
    type_need: ColorSpace, rounding: Rounding
) -> Option<ColorConvert16Ptr> {
    if rounding == Rounding::Fingerprint {
        return fingerprint::ycbcr_to_rgb_convert_func(type_need);
    }
    match type_need {
        ColorSpace::RGB => Some(scalar::ycbcr_to_rgb_inner_16_scalar::<false>),
        ColorSpace::RGBA => Some(scalar::ycbcr_to_rgba_inner_16_scalar::<false>),
        ColorSpace::BGRA => Some(scalar::ycbcr_to_rgba_inner_16_scalar::<true>),
        ColorSpace::BGR => Some(scalar::ycbcr_to_rgb_inner_16_scalar::<true>),
        _ => None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precise_recovery_color_vectors() {
        let vectors = [
            (114, 107, 52),
            (0, 0, 0),
            (255, 255, 255),
            (128, 128, 128),
            (0, 255, 0),
            (255, 0, 255),
            (1, 127, 129),
            (254, 129, 127),
            (16, 16, 240),
            (235, 240, 16)
        ];
        for format in [ColorSpace::RGB, ColorSpace::RGBA, ColorSpace::BGR, ColorSpace::BGRA] {
            let convert = choose_ycbcr_to_rgb_convert_func(format, Rounding::Libjpeg).unwrap();
            let convert_row = choose_ycbcr_to_rgb_row_func(format, Rounding::Libjpeg).unwrap();
            let channels = format.num_components();
            for (y, cb, cr) in vectors {
                let u = i32::from(cb) - 128;
                let v = i32::from(cr) - 128;
                let red = (i32::from(y) + ((91_881 * v + 32_768) >> 16)).clamp(0, 255) as u8;
                let green = (i32::from(y) + ((-46_802 * v - 22_554 * u + 32_768) >> 16))
                    .clamp(0, 255) as u8;
                let blue = (i32::from(y) + ((116_130 * u + 32_768) >> 16)).clamp(0, 255) as u8;
                let expected = if matches!(format, ColorSpace::BGR | ColorSpace::BGRA) {
                    [blue, green, red, 255]
                } else {
                    [red, green, blue, 255]
                };
                let mut output = [0xa5; 80];
                let mut offset = 7;
                convert(&[y; 16], &[cb; 16], &[cr; 16], &mut output, &mut offset);
                assert_eq!(offset, 7 + 16 * channels);
                assert!(output[..7].iter().chain(&output[offset..]).all(|&b| b == 0xa5));
                let mut row = [0; 16 * 4];
                let row = &mut row[..16 * channels];
                convert_row(&[y; 16], &[cb; 16], &[cr; 16], row, 16);
                for pixel in output[7..offset].chunks_exact(channels).chain(row.chunks_exact(channels)) {
                    assert_eq!(pixel, &expected[..channels], "{format:?}, {y}/{cb}/{cr}");
                }
            }
        }
    }
}
