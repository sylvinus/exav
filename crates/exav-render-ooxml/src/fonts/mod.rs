// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
#![cfg_attr(
    all(
        any(),
        any(),
        not(any()),
        not(any()),
        not(any())
    ),
    no_std
)]


use std::borrow::Cow;
use std::vec::Vec;
#[cfg(not(any()))]
use core::ffi::{c_uint, c_void};
use core::fmt;
#[cfg(not(any()))]
use core::ptr::{self, NonNull};

mod embedded;
mod substitution;
pub use embedded::embedded_font_definitions;
pub use substitution::{FontNeed, FontPolicy, FontSubstitution, SubstitutionReason};

pub const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    Zstd,
    Woff2tZstd,
    Woff2,
}

impl Codec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zstd => "zstd",
            Self::Woff2tZstd => "woff2t+zstd",
            Self::Woff2 => "woff2",
        }
    }
}

impl core::str::FromStr for Codec {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "zstd" => Ok(Self::Zstd),
            "woff2t+zstd" => Ok(Self::Woff2tZstd),
            "woff2" => Ok(Self::Woff2),
            _ => Err("unsupported font face codec"),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct Decoded {
    pub font: Vec<u8>,
    pub payload: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DecodeError {
    NotZstd,
    MissingContentSize,
    MissingChecksum,
    TooLarge { size: u64, max: usize },
    Corrupt,
    ChecksumMismatch,
    WrongDictionary,
    Truncated,
    TrailingData,
    AllocationFailed,
    Woff2Reconstruction,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotZstd => f.write_str("font face is not a zstd frame"),
            Self::MissingContentSize => f.write_str("font face has no decoded content size"),
            Self::MissingChecksum => f.write_str("font face has no content checksum"),
            Self::TooLarge { size, max } => {
                write!(
                    f,
                    "font face is too large: {size} decoded bytes exceed {max}"
                )
            }
            Self::Corrupt => f.write_str("font face is corrupt or uses a wrong dictionary"),
            Self::ChecksumMismatch => {
                f.write_str("font face checksum failed: corrupt face or wrong dictionary")
            }
            Self::WrongDictionary => f.write_str("font face dictionary is missing or wrong"),
            Self::Truncated => f.write_str("font face is truncated"),
            Self::TrailingData => f.write_str("font face must contain exactly one zstd frame"),
            Self::AllocationFailed => f.write_str("cannot allocate memory for font face"),
            Self::Woff2Reconstruction => f.write_str("font face WOFF2 reconstruction failed"),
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
impl std::error::Error for DecodeError {}

pub fn is_zstd(bytes: &[u8]) -> bool {
    bytes.starts_with(&ZSTD_MAGIC)
}

pub const WOFF2T_MAX_OUTPUT: usize = 64 << 20;

