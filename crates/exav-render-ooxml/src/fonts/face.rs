// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::string::String;
use core::fmt;

use crate::fonts::{Codec, DecodeError, Decoded, decode_face, is_zstd};

pub const DEFAULT_MAX_OUTPUT: usize = 64 << 20;
pub const MAX_OUTPUT_LIMIT: usize = 0x7fff_ffff;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaceError {
    UnsupportedCodec(String),
    InvalidMaxOutput,
    Decode(DecodeError),
}

impl fmt::Display for FaceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCodec(codec) => write!(f, "unsupported font face codec: {codec}"),
            Self::InvalidMaxOutput => {
                f.write_str("font face maxOutput must be an integer from 0 to 2147483647")
            }
            Self::Decode(error) => fmt::Display::fmt(error, f),
        }
    }
}

#[cfg(any(
    not(any()),
    not(any()),
    any(),
    any(),
    any()
))]
impl std::error::Error for FaceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Decode(error) => Some(error),
            _ => None,
        }
    }
}

#[inline(never)]
pub fn decode_font_face(
    bytes: &[u8],
    codec: &str,
    dict: Option<&[u8]>,
    max_output: Option<usize>,
) -> Result<Decoded, FaceError> {
    let codec = codec
        .parse::<Codec>()
        .map_err(|_| FaceError::UnsupportedCodec(String::from(codec)))?;
    #[cfg(not(any()))]
    if codec == Codec::Woff2 {
        return Err(FaceError::UnsupportedCodec(String::from(codec.as_str())));
    }
    if codec != Codec::Woff2 && !is_zstd(bytes) {
        return Ok(Decoded {
            font: bytes.to_vec(),
            payload: None,
        });
    }
    let max_output = max_output.unwrap_or(DEFAULT_MAX_OUTPUT);
    if max_output > MAX_OUTPUT_LIMIT {
        return Err(if codec == Codec::Woff2 {
            FaceError::Decode(DecodeError::Woff2Reconstruction)
        } else {
            FaceError::InvalidMaxOutput
        });
    }
    decode_face(bytes, dict, codec, max_output).map_err(FaceError::Decode)
}

/// [`decode_font_face`] with the output limit as a JavaScript number.
#[inline(never)]
pub fn decode_font_face_js(
    bytes: &[u8],
    codec: &str,
    dict: Option<&[u8]>,
    max_output: Option<f64>,
) -> Result<Decoded, FaceError> {
    let max_output = match (max_output, codec.parse::<Codec>()) {
        #[cfg(any())]
        (Some(value), Ok(Codec::Woff2)) => Some(
            max_output_from_f64(value)
                .map_err(|_| FaceError::Decode(DecodeError::Woff2Reconstruction))?,
        ),
        (Some(value), Ok(Codec::Zstd | Codec::Woff2tZstd)) if is_zstd(bytes) => {
            Some(max_output_from_f64(value)?)
        }
        _ => None,
    };
    decode_font_face(bytes, codec, dict, max_output)
}

pub fn max_output_from_f64(value: f64) -> Result<usize, FaceError> {
    if value.is_finite()
        && (0.0..=MAX_OUTPUT_LIMIT as f64).contains(&value)
        && value == value as usize as f64
    {
        Ok(value as usize)
    } else {
        Err(FaceError::InvalidMaxOutput)
    }
}

