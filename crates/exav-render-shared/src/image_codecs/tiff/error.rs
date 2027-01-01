use std::error::Error;
use std::fmt;
use std::io;
use std::str;
use std::string;

use crate::image_codecs::tiff::decoder::ChunkType;
use crate::image_codecs::tiff::tags::{
    CompressionMethod, PhotometricInterpretation, PlanarConfiguration, SampleFormat, Tag,
};
use crate::image_codecs::tiff::ColorType;

/// Tiff error kinds.
#[derive(Debug)]
pub enum TiffError {
    /// The Image is not formatted properly.
    FormatError(TiffFormatError),
    /// The Decoder does not support features required by the image.
    UnsupportedError(TiffUnsupportedError),
    /// An I/O Error occurred while decoding the image.
    IoError(io::Error),
    /// The Limits of the Decoder is exceeded.
    LimitsExceeded,
    /// An integer conversion to or from a platform size failed.
    IntSizeError,
    /// The image does not support the requested operation
    UsageError(UsageError),
}

impl fmt::Display for TiffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FormatError(err) => write!(f, "format error: {err}"),
            Self::UnsupportedError(err) => write!(f, "unsupported error: {err}"),
            Self::IoError(err) => write!(f, "{err}"),
            Self::LimitsExceeded => write!(f, "decoder limits exceeded"),
            Self::IntSizeError => write!(f, "platform or format size limits exceeded"),
            Self::UsageError(err) => write!(f, "usage error: {err}"),
        }
    }
}

impl Error for TiffError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FormatError(err) => Some(err),
            Self::UnsupportedError(err) => Some(err),
            Self::IoError(err) => Some(err),
            Self::UsageError(err) => Some(err),
            Self::LimitsExceeded | Self::IntSizeError => None,
        }
    }
}

impl From<TiffFormatError> for TiffError {
    fn from(err: TiffFormatError) -> TiffError {
        TiffError::FormatError(err)
    }
}

impl From<TiffUnsupportedError> for TiffError {
    fn from(err: TiffUnsupportedError) -> TiffError {
        TiffError::UnsupportedError(err)
    }
}

impl From<io::Error> for TiffError {
    fn from(err: io::Error) -> TiffError {
        TiffError::IoError(err)
    }
}

impl From<UsageError> for TiffError {
    fn from(err: UsageError) -> TiffError {
        TiffError::UsageError(err)
    }
}

/// The image is not formatted properly.
///
/// This indicates that the encoder producing the image might behave incorrectly or that the
/// input file has been corrupted.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum TiffFormatError {
    TiffSignatureNotFound,
    TiffSignatureInvalid,
    ImageFileDirectoryNotFound,
    InconsistentSizesEncountered,
    InvalidDimensions(u32, u32),
    InvalidTag,
    InvalidTagValueType(Tag),
    RequiredTagNotFound(Tag),
    UnknownPredictor(u16),
    UnknownPlanarConfiguration(u16),
    InvalidTypeForTag,
    StripTileTagConflict,
    CycleInOffsets,
    SamplesPerPixelIsZero,
    CompressedDataCorrupt(String),
}

impl fmt::Display for TiffFormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TiffSignatureNotFound => write!(f, "TIFF signature not found"),
            Self::TiffSignatureInvalid => write!(f, "TIFF signature invalid"),
            Self::ImageFileDirectoryNotFound => write!(f, "image file directory not found"),
            Self::InconsistentSizesEncountered => write!(f, "inconsistent sizes encountered"),
            Self::InvalidDimensions(width, height) => {
                write!(f, "invalid dimensions: {width}x{height}")
            }
            Self::InvalidTag => write!(f, "image contains invalid tag"),
            Self::InvalidTagValueType(tag) => {
                write!(f, "tag `{tag:?}` did not have the expected value type")
            }
            Self::RequiredTagNotFound(tag) => write!(f, "required tag `{tag:?}` not found"),
            Self::UnknownPredictor(pred) => {
                write!(f, "unknown predictor “{pred}” encountered")
            }
            Self::UnknownPlanarConfiguration(cfg) => {
                write!(f, "unknown planar configuration “{cfg}”")
            }
            Self::InvalidTypeForTag => write!(f, "tag has invalid type"),
            Self::StripTileTagConflict => write!(f, "file should contain either (StripByteCounts and StripOffsets) or (TileByteCounts and TileOffsets), other combination was found"),
            Self::CycleInOffsets => write!(f, "file contained a cycle in the list of IFDs"),
            Self::SamplesPerPixelIsZero => write!(f, "samples per pixel is zero"),
            Self::CompressedDataCorrupt(message) => {
                write!(f, "compressed data is corrupt: {message}")
            }
        }
    }
}

impl Error for TiffFormatError {}

/// The Decoder does not support features required by the image.
///
/// This only captures known failures for which the standard either does not require support or an
/// implementation has been planned but not yet completed. Some variants may become unused over
/// time and will then get deprecated before being removed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TiffUnsupportedError {
    FloatingPointPredictor(ColorType),
    HorizontalPredictor(ColorType),
    InconsistentBitsPerSample(Vec<u8>),
    InterpretationWithBits(PhotometricInterpretation, Vec<u8>),
    UnknownInterpretation,
    UnknownCompressionMethod,
    UnsupportedCompressionMethod(CompressionMethod),
    UnsupportedSampleDepth(u8),
    UnsupportedSampleFormat(Vec<SampleFormat>),
    UnsupportedColorType(ColorType),
    UnsupportedBitsPerChannel(u8),
    UnsupportedPlanarConfig(Option<PlanarConfiguration>),
    UnsupportedDataType,
    UnsupportedInterpretation(PhotometricInterpretation),
    MisalignedTileBoundaries,
}

impl fmt::Display for TiffUnsupportedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FloatingPointPredictor(color_type) => {
                write!(f, "floating point predictor for {color_type:?} is unsupported")
            }
            Self::HorizontalPredictor(color_type) => {
                write!(f, "horizontal predictor for {color_type:?} is unsupported")
            }
            Self::InconsistentBitsPerSample(bits_per_sample) => {
                write!(f, "inconsistent bits per sample: {bits_per_sample:?}")
            }
            Self::InterpretationWithBits(interpretation, bits_per_sample) => write!(f, "Photometric interpretation {interpretation:?} with bits per sample {bits_per_sample:?} is unsupported"),
            Self::UnknownInterpretation => write!(f, "unknown photometric interpretation"),
            Self::UnknownCompressionMethod => write!(f, "unknown compression method"),
            Self::UnsupportedCompressionMethod(method) => {
                write!(f, "compression method {method:?} is unsupported")
            }
            Self::UnsupportedSampleDepth(depth) => {
                write!(f, "{depth} samples per pixel is unsupported")
            }
            Self::UnsupportedSampleFormat(sample_format) => {
                write!(f, "sample format {sample_format:?} is unsupported")
            }
            Self::UnsupportedColorType(color_type) => {
                write!(f, "color type {color_type:?} is unsupported")
            }
            Self::UnsupportedBitsPerChannel(bits_per_channel) => {
                write!(f, "{bits_per_channel} bits per channel not supported")
            }
            Self::UnsupportedPlanarConfig(planar) => {
                write!(f, "unsupported planar configuration “{planar:?}”")
            }
            Self::UnsupportedDataType => write!(f, "unsupported data type."),
            Self::UnsupportedInterpretation(interpretation) => {
                write!(f, "unsupported photometric interpretation \"{interpretation:?}\"")
            }
            Self::MisalignedTileBoundaries => {
                write!(f, "tile rows are not aligned to byte boundaries")
            }
        }
    }
}

impl Error for TiffUnsupportedError {}

/// User attempted to use the Decoder in a way that is incompatible with a specific image.
///
/// For example: attempting to read a tile from a stripped image.
#[derive(Debug)]
#[non_exhaustive]
pub enum UsageError {
    InvalidChunkType(ChunkType, ChunkType),
    InvalidChunkIndex(u32),
    PredictorCompressionMismatch,
    PredictorIncompatible,
    PredictorUnavailable,
    InsufficientOutputBufferSize { needed: usize, provided: usize },
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChunkType(expected, actual) => write!(f, "requested operation is only valid for images with chunk encoding of type {expected:?} but got {actual:?}"),
            Self::InvalidChunkIndex(index) => {
                write!(f, "invalid chunk index ({index}) requested")
            }
            Self::PredictorCompressionMismatch => write!(f, "requested predictor is not compatible with the requested compression"),
            Self::PredictorIncompatible => write!(f, "the requested predictor is not compatible with the image's format"),
            Self::PredictorUnavailable => write!(f, "the requested predictor is not available"),
            Self::InsufficientOutputBufferSize { needed, provided } => write!(f, "the borrowed output buffer is not large enough for the decoded data, needed {needed} but have {provided}"),
        }
    }
}

impl Error for UsageError {}

impl From<str::Utf8Error> for TiffError {
    fn from(_err: str::Utf8Error) -> TiffError {
        TiffError::FormatError(TiffFormatError::InvalidTag)
    }
}

impl From<string::FromUtf8Error> for TiffError {
    fn from(_err: string::FromUtf8Error) -> TiffError {
        TiffError::FormatError(TiffFormatError::InvalidTag)
    }
}

impl From<std::num::TryFromIntError> for TiffError {
    fn from(_err: std::num::TryFromIntError) -> TiffError {
        TiffError::IntSizeError
    }
}

#[cfg(true)]
impl From<weezl::LzwError> for TiffError {
    fn from(err: weezl::LzwError) -> TiffError {
        TiffError::FormatError(TiffFormatError::CompressedDataCorrupt(err.to_string()))
    }
}

#[cfg(true)]
impl From<zune_jpeg_04::errors::DecodeErrors> for TiffError {
    fn from(err: zune_jpeg_04::errors::DecodeErrors) -> Self {
        TiffError::FormatError(TiffFormatError::CompressedDataCorrupt(err.to_string()))
    }
}

/// Result of an image decoding/encoding process
pub type TiffResult<T> = Result<T, TiffError>;
