/*
 * Copyright (c) 2023.
 *
 * This software is free software;
 *
 * You can redistribute it or modify it under terms of the MIT, Apache License or Zlib license
 */

//! The JPEG decoder: `zune-jpeg` 0.5.19, edited in place. README.md lists what
//! differs from upstream. Everything outside goes through `crate::jpeg`.

pub use cancel::{CancelCheck, NeverCancel};
pub use components::{ComponentID, SampleRatios};
pub use decoder::{
    ImageInfo, JpegDecoder, PlaneInfo, QuantizationTable, RawDecodeSession, RawImcuRowStatus,
    ScanlineDecodeSession, ScanlineReadStatus, ScanlineStatus
};
pub use fingerprint::Rounding;
pub use marker::Marker;
pub use zune_core::options::JpegScale;

mod alloc_util;
mod bitstream;
mod bitstream_arith;
mod cancel;
mod color_convert;
mod components;
mod decoder;
pub mod errors;
mod fingerprint;
mod headers;
mod huffman;
mod idct;
mod marker;
mod mcu;
mod mcu_prog;
mod misc;
mod scaled;
mod upsampler;
mod worker;
