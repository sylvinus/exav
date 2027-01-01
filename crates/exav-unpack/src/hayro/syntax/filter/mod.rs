//! The filters that decode the streams of a PDF.

mod ascii_85;
pub(crate) mod ascii_hex;
mod brotli;
#[cfg(feature = "pdf-pages")]
pub mod ccitt;
#[cfg(feature = "pdf-pages")]
pub mod dct;
#[cfg(feature = "pdf-pages")]
pub mod jbig2;
#[cfg(feature = "pdf-pages")]
pub mod jpx;
mod lzw_flate;
mod png;
mod predictor;
#[cfg(feature = "pdf-pages")]
pub mod rows;
mod run_length;

use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Name;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::stream::DecodeFailure;
use alloc::vec::Vec;
use core::ops::Deref;

/// The bytes held before a stream's consumer is given them.
const CHUNK: usize = 64 << 10;

/// Takes bytes as they are decoded, and returns `false` when it wants no more.
type Consumer<'a> = &'a mut dyn FnMut(&[u8]) -> bool;

/// Where a decoder writes: a buffer within a bound, or a consumer that is given
/// the bytes as they are decoded.
pub(crate) struct Output<'a> {
    pub(crate) data: Vec<u8>,
    max: usize,
    consumer: Option<Consumer<'a>>,
    /// The bound was passed.
    pub(crate) cut: bool,
}

impl<'a> Output<'a> {
    pub(crate) fn bounded(max: usize) -> Self {
        Self {
            data: Vec::new(),
            max,
            consumer: None,
            cut: false,
        }
    }

    #[cfg(feature = "pdf-pages")]
    pub(crate) fn streamed(consumer: Consumer<'a>) -> Self {
        Self {
            data: Vec::new(),
            max: usize::MAX,
            consumer: Some(consumer),
            cut: false,
        }
    }

    /// Asked by a decoder after it has written: whether it is to stop.
    pub(crate) fn over(&mut self) -> bool {
        match &mut self.consumer {
            Some(consumer) => {
                if self.data.len() < CHUNK {
                    return false;
                }
                let more = consumer(&self.data);
                self.data.clear();
                !more
            }
            None => {
                self.cut = self.data.len() > self.max;
                self.cut
            }
        }
    }

    /// Whether one more byte would pass the bound.
    pub(crate) fn full(&self) -> bool {
        self.consumer.is_none() && self.data.len() >= self.max
    }

    /// Gives the consumer what is left.
    #[cfg(feature = "pdf-pages")]
    pub(crate) fn finish(mut self) {
        if let Some(consumer) = &mut self.consumer
            && !self.data.is_empty()
        {
            consumer(&self.data);
        }
    }
}

/// What one decoder produced, within a bound.
pub(crate) struct Step {
    pub(crate) data: Vec<u8>,
    /// The output reached the bound and was cut there.
    pub(crate) truncated: bool,
    /// The decoder met damage after producing `data`, which holds what came
    /// before it.
    pub(crate) part_way: bool,
    /// The input is not empty and nothing came out of it.
    pub(crate) failed: bool,
    /// The parameters of the predictor cannot be read: `data` is not undone.
    pub(crate) predictor_unreadable: bool,
}

impl Step {
    /// A decoder of `input` that gave `data` and ended on damage when
    /// `damaged`. It failed when nothing came out of input that was not empty.
    pub(crate) fn with_damage(data: Vec<u8>, input: &[u8], damaged: bool) -> Self {
        Self {
            failed: data.is_empty() && !input.is_empty() && damaged,
            part_way: damaged && !data.is_empty(),
            data,
            truncated: false,
            predictor_unreadable: false,
        }
    }

    /// What a Flate or Brotli decoder wrote to `out`, with the predictor of
    /// `params` undone when `predict`.
    pub(crate) fn predicted(
        out: Output<'_>,
        input: &[u8],
        damaged: bool,
        params: &Dict<'_>,
        max: usize,
        predict: bool,
    ) -> Self {
        if out.cut {
            return Self::cut(out.data, max);
        }
        let mut step = Self::with_damage(out.data, input, damaged);
        if predict && !step.data.is_empty() {
            match predictor::apply(core::mem::take(&mut step.data), params) {
                Ok(data) => step.data = data,
                Err(data) => {
                    step.data = data;
                    step.predictor_unreadable = true;
                }
            }
        }
        step
    }

    /// A decoder that stopped at the bound.
    pub(crate) fn cut(mut data: Vec<u8>, max: usize) -> Self {
        data.truncate(max);
        Self {
            data,
            truncated: true,
            part_way: false,
            failed: false,
            predictor_unreadable: false,
        }
    }

    fn into_result(self) -> Result<Vec<u8>, DecodeFailure> {
        if self.truncated {
            Err(DecodeFailure::TooLarge)
        } else if self.failed || self.predictor_unreadable {
            Err(DecodeFailure::StreamDecode)
        } else {
            Ok(self.data)
        }
    }
}

/// A data filter.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub enum Filter {
    /// ASCII hexadecimal encoding.
    #[default]
    AsciiHexDecode,
    /// ASCII base-85 encoding.
    Ascii85Decode,
    /// Lempel-Ziv-Welch (LZW) compression.
    LzwDecode,
    /// DEFLATE compression (zlib/gzip).
    FlateDecode,
    /// Brotli compression (RFC 7932).
    BrotliDecode,
    /// Run-length encoding compression.
    RunLengthDecode,
    /// CCITT Group 3 or Group 4 fax compression.
    CcittFaxDecode,
    /// JBIG2 compression for bi-level images.
    Jbig2Decode,
    /// JPEG (DCT) compression.
    DctDecode,
    /// JPEG 2000 compression.
    JpxDecode,
    /// Encryption filter.
    Crypt,
}

impl Filter {
    pub(crate) fn from_name(name: Name<'_>) -> Option<Self> {
        match name.deref() {
            ASCII_HEX_DECODE | ASCII_HEX_DECODE_ABBREVIATION => Some(Self::AsciiHexDecode),
            ASCII85_DECODE | ASCII85_DECODE_ABBREVIATION => Some(Self::Ascii85Decode),
            LZW_DECODE | LZW_DECODE_ABBREVIATION => Some(Self::LzwDecode),
            FLATE_DECODE | FLATE_DECODE_ABBREVIATION => Some(Self::FlateDecode),
            BROTLI_DECODE => Some(Self::BrotliDecode),
            RUN_LENGTH_DECODE | RUN_LENGTH_DECODE_ABBREVIATION => Some(Self::RunLengthDecode),
            CCITTFAX_DECODE | CCITTFAX_DECODE_ABBREVIATION => Some(Self::CcittFaxDecode),
            JBIG2_DECODE => Some(Self::Jbig2Decode),
            DCT_DECODE | DCT_DECODE_ABBREVIATION => Some(Self::DctDecode),
            JPX_DECODE => Some(Self::JpxDecode),
            CRYPT => Some(Self::Crypt),
            _ => None,
        }
    }

    pub(crate) fn is_image_codec(&self) -> bool {
        matches!(
            self,
            Self::DctDecode | Self::JpxDecode | Self::Jbig2Decode | Self::CcittFaxDecode
        )
    }

    /// Decodes `data` with this filter when it is not an image codec, giving
    /// at most `max` bytes. `predict` says whether a Flate or LZW stream's
    /// predictor is undone. `None` for an image codec and for `Crypt`.
    pub(crate) fn decode_step(
        &self,
        data: &[u8],
        params: &Dict<'_>,
        max: u64,
        predict: bool,
    ) -> Option<Step> {
        let max = usize::try_from(max).unwrap_or(usize::MAX);
        Some(match self {
            Self::AsciiHexDecode => ascii_hex::decode_bounded(data, max),
            Self::Ascii85Decode => ascii_85::decode_bounded(data, max),
            Self::RunLengthDecode => run_length::decode_bounded(data, max),
            Self::LzwDecode => lzw_flate::lzw::decode_bounded(data, params, max, predict),
            Self::FlateDecode => lzw_flate::flate::decode_bounded(data, params, max, predict),
            Self::BrotliDecode => brotli::decode_bounded(data, params, max, predict),
            _ => return None,
        })
    }

    /// Decodes `data`, giving at most `max` bytes. The pixels of an image codec
    /// are no data: it is an error here.
    pub(crate) fn apply(
        &self,
        data: &[u8],
        params: &Dict<'_>,
        max: u64,
    ) -> Result<Vec<u8>, DecodeFailure> {
        match self.decode_step(data, params, max, true) {
            Some(step) => step.into_result(),
            None if self.is_image_codec() => Err(DecodeFailure::ImageDecode),
            None => Err(DecodeFailure::StreamDecode),
        }
    }
}
