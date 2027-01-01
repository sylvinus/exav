//! Perceptual image hashes: a DCT hash of an image's luminance, the kind
//! called "pHash", with every step that tells one implementation from another
//! a parameter, and two settings of those steps that reproduce existing tools:
//!
//! - [`Preset::ClamAv`]: the hash ClamAV matches `fuzzy_img#` signatures
//!   against, equal to `sigtool --fuzzy-img` from ClamAV 1.4.6 and 1.5.4 where
//!   that gives one, and the hash of the picture as shown where it does not;
//! - [`Preset::ImagehashPhash`]: Python `imagehash.phash(Image.open(f))` with
//!   its default arguments, equal wherever this crate's decoders give Pillow's
//!   pixels: not on every JPEG, which Pillow decodes with libjpeg-turbo (the
//!   README has the details).
//!
//! The pipeline: decode, convert to grey ([`Grey`]), resize to a square of
//! `hash_size × highfreq_factor` pixels ([`Resize`]), take a 2-D DCT-II in
//! [`Precision`], keep the top-left `hash_size × hash_size` block (or the one
//! next to it, without the DC term), and set each bit where its coefficient
//! is above the block's median or mean ([`Threshold`]). The bits are read row
//! by row, the first the most significant, as both tools print them.
//!
//! ```no_run
//! use exav_imagehash::{Hasher, Params, Preset};
//!
//! let bytes = std::fs::read("logo.png").unwrap();
//! let clamav = Hasher::new(Preset::ClamAv).hash(&bytes).unwrap();
//! println!("{clamav}"); // 16 hex digits, as `sigtool --fuzzy-img` prints
//!
//! let p = Params { hash_size: 16, ..Params::IMAGEHASH_PHASH };
//! let big = Hasher::with_params(p).unwrap().hash(&bytes).unwrap();
//! assert_eq!(big.bits().len(), 256);
//! ```

#![forbid(unsafe_code)]

use std::fmt;
use std::str::FromStr;

use exav_render::image::{Channels, Pixels, Samples};
use exav_unpack::JpegSegments;
use image::{DynamicImage, GrayImage, ImageBuffer, imageops::FilterType};

mod dct;
mod lanczos;
mod pillow;

use dct::dct2d;

pub use exav_render::image::Format;
pub use pillow::PillowFilter;

/// The most a decoded image may take for a hash: the `image` crate's default,
/// which ClamAV decodes with. An image past it has no hash there.
pub const DECODE_MAX: u64 = 512 * 1024 * 1024;

/// The format's bit in a [`Formats`]: its place in [`Format::ALL`].
fn bit(f: Format) -> u16 {
    Format::ALL
        .iter()
        .position(|x| *x == f)
        .map_or(0, |at| 1 << at)
}

/// A set of formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Formats(u16);

impl Formats {
    pub const NONE: Formats = Formats(0);

    /// What clamscan treats as graphics (`Target:5`), and so the only images
    /// it hashes while scanning: PNG, GIF, JPEG, TIFF and BMP. `sigtool
    /// --fuzzy-img` decodes more.
    pub const CLAMAV_GRAPHICS: Formats = Formats(0b1_1111);

    /// Every format this build decodes, JPEG 2000 and JBIG2 included,
    /// which libclamav does not decode.
    pub const ALL: Formats = Formats(u16::MAX);

    /// Every format this build decodes.
    pub fn all() -> Formats {
        Formats::ALL
    }

    pub fn contains(self, f: Format) -> bool {
        self.0 & bit(f) != 0
    }

    pub fn with(self, f: Format) -> Formats {
        Formats(self.0 | bit(f))
    }

    pub fn iter(self) -> impl Iterator<Item = Format> {
        Format::ALL
            .iter()
            .copied()
            .filter(move |f| self.contains(*f))
    }
}

/// How the decoded image becomes grey.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Grey {
    /// To 8-bit RGB as the `image` crate converts, then
    /// `0.299 R + 0.587 G + 0.114 B` in `f32`, rounded half away from zero:
    /// ClamAV's.
    Bt601Float,
    /// Pillow's `convert("L")` from the mode Pillow decodes the file to: the
    /// same weights in 16-bit fixed point, 16-bit grey saturating at 255,
    /// 16-bit colour through its high byte (a PPM's scaled to 8 bits, as
    /// Pillow reads one): imagehash's.
    Pillow,
}

/// How the grey image is resized to the DCT's square.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Resize {
    /// The `image` crate's Lanczos (3 lobes): ClamAV's. A grey image is run
    /// through a copy of the crate's resize for one channel, giving the same
    /// bytes.
    Lanczos3,
    /// The `image` crate's Catmull-Rom.
    CatmullRom,
    /// The `image` crate's Gaussian.
    Gaussian,
    /// The `image` crate's bilinear.
    Triangle,
    /// The `image` crate's nearest neighbour.
    Nearest,
    /// Pillow's `Image.resize` with this filter; `PillowFilter::Lanczos` is
    /// imagehash's.
    Pillow(PillowFilter),
}

/// The arithmetic of the DCT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Precision {
    /// Pixels as `value / 255` in `f32`: ClamAV's.
    F32,
    /// Pixels as `0..=255` in `f64`, as `scipy.fftpack.dct` takes them:
    /// imagehash's.
    F64,
}

/// What each coefficient is compared with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Threshold {
    /// The block's median (the mean of the two middle values when even).
    Median,
    /// The block's mean.
    Mean,
}

/// Every step of the hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Bits per side: the hash has `hash_size²` bits.
    pub hash_size: u32,
    /// The DCT is `hash_size × highfreq_factor` square.
    pub highfreq_factor: u32,
    pub grey: Grey,
    pub resize: Resize,
    pub precision: Precision,
    pub threshold: Threshold,
    /// Keep the DC term: the block is the top-left one. Without it, the block
    /// starts one row and one column in.
    pub keep_dc: bool,
    /// The formats hashed; any other file is [`Error::Unsupported`].
    pub formats: Formats,
    /// The most memory the hash of an image may take beyond the file, at any
    /// one time: its decoded pixels with the grey copy made beside them
    /// (none for 8-bit grey, and for RGB when it is greyed in place), and then
    /// the grey pixels with what the resize works in. Past it the image is
    /// [`Error::TooLarge`]. The decode is capped at 512 MiB (the `image`
    /// crate's default, which ClamAV decodes with) whatever this is; the rest
    /// is not.
    pub max_decode_bytes: u64,
}

/// Largest DCT side the parameters may ask for.
const MAX_SIDE: u32 = 4096;

impl Params {
    /// ClamAV's `fuzzy_img` hash, on every format this build decodes, as
    /// `sigtool --fuzzy-img` hashes them. A scan that does what clamscan does
    /// limits `formats` to [`Formats::CLAMAV_GRAPHICS`].
    pub const CLAMAV: Params = Params {
        hash_size: 8,
        highfreq_factor: 4,
        grey: Grey::Bt601Float,
        resize: Resize::Lanczos3,
        precision: Precision::F32,
        threshold: Threshold::Median,
        keep_dc: true,
        formats: Formats::ALL,
        max_decode_bytes: DECODE_MAX,
    };

    /// Python `imagehash.phash` with its defaults, on every format this build
    /// decodes.
    pub const IMAGEHASH_PHASH: Params = Params {
        hash_size: 8,
        highfreq_factor: 4,
        grey: Grey::Pillow,
        resize: Resize::Pillow(PillowFilter::Lanczos),
        precision: Precision::F64,
        threshold: Threshold::Median,
        keep_dc: true,
        formats: Formats::ALL,
        max_decode_bytes: DECODE_MAX,
    };

    fn side(&self) -> u32 {
        self.hash_size * self.highfreq_factor
    }

    fn check(&self) -> Result<(), Error> {
        if self.hash_size < 2 {
            return Err(Error::InvalidParams("hash size must be at least 2"));
        }
        if self.highfreq_factor < 1 {
            return Err(Error::InvalidParams("highfreq factor must be at least 1"));
        }
        let side = self.hash_size.checked_mul(self.highfreq_factor);
        if side.is_none_or(|s| s > MAX_SIDE) {
            return Err(Error::InvalidParams(
                "hash size × highfreq factor is over 4096",
            ));
        }
        if !self.keep_dc && self.highfreq_factor < 2 {
            return Err(Error::InvalidParams(
                "without the DC term the highfreq factor must be at least 2",
            ));
        }
        Ok(())
    }
}

/// A named setting of [`Params`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Preset {
    /// [`Params::CLAMAV`].
    ClamAv,
    /// [`Params::IMAGEHASH_PHASH`].
    ImagehashPhash,
}

impl Preset {
    pub fn params(self) -> Params {
        match self {
            Preset::ClamAv => Params::CLAMAV,
            Preset::ImagehashPhash => Params::IMAGEHASH_PHASH,
        }
    }
}

/// Why an image has no hash.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Not one of the formats asked for.
    Unsupported,
    /// A corrupt image, one the decoders do not read, or one past 512 MiB
    /// decoded.
    Undecodable,
    /// A decoder panicked, caught: the image may be one that hashes elsewhere.
    Panicked,
    /// Decoding it, or resizing it, takes more than `max_decode_bytes`
    /// (decoding only when that is under 512 MiB).
    TooLarge,
    InvalidParams(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unsupported => f.write_str("not an image of the formats asked for"),
            Error::Undecodable => f.write_str("undecodable image"),
            Error::Panicked => f.write_str("the image decoder failed"),
            Error::TooLarge => f.write_str("image too large to hash within the limit"),
            Error::InvalidParams(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for Error {}

/// A hash: `hash_size²` bits.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageHash {
    bits: Vec<bool>,
}

impl ImageHash {
    pub fn bits(&self) -> &[bool] {
        &self.bits
    }

    /// The bits as a big-endian number, as [`fmt::Display`] prints it in hex.
    pub fn to_bytes(&self) -> Vec<u8> {
        let pad = (8 - self.bits.len() % 8) % 8;
        let padded: Vec<bool> = std::iter::repeat_n(false, pad)
            .chain(self.bits.iter().copied())
            .collect();
        padded
            .chunks(8)
            .map(|c| c.iter().fold(0u8, |b, &bit| (b << 1) | u8::from(bit)))
            .collect()
    }

    /// The number of bits that differ, or `None` between hashes of different
    /// sizes.
    pub fn distance(&self, other: &ImageHash) -> Option<u32> {
        (self.bits.len() == other.bits.len()).then(|| {
            self.bits
                .iter()
                .zip(&other.bits)
                .filter(|(a, b)| a != b)
                .count() as u32
        })
    }
}

/// Hex, `ceil(bits / 4)` digits: imagehash's `str(hash)`, and for 64 bits
/// `sigtool --fuzzy-img`'s.
impl fmt::Display for ImageHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pad = (4 - self.bits.len() % 4) % 4;
        let padded: Vec<bool> = std::iter::repeat_n(false, pad)
            .chain(self.bits.iter().copied())
            .collect();
        for nibble in padded.chunks(4) {
            let v = nibble.iter().fold(0u32, |n, &b| (n << 1) | u32::from(b));
            write!(f, "{v:x}")?;
        }
        Ok(())
    }
}

/// From hex: 4 bits per digit.
impl FromStr for ImageHash {
    type Err = Error;

    fn from_str(s: &str) -> Result<ImageHash, Error> {
        let mut bits = Vec::with_capacity(s.len() * 4);
        for c in s.chars() {
            let v = c
                .to_digit(16)
                .ok_or(Error::InvalidParams("not a hex hash"))?;
            bits.extend((0..4).rev().map(|i| v >> i & 1 == 1));
        }
        if bits.is_empty() {
            return Err(Error::InvalidParams("not a hex hash"));
        }
        Ok(ImageHash { bits })
    }
}

/// Computes hashes with one set of [`Params`].
#[derive(Clone, Debug)]
pub struct Hasher {
    params: Params,
}

impl Hasher {
    pub fn new(preset: Preset) -> Hasher {
        Hasher {
            params: preset.params(),
        }
    }

    pub fn with_params(params: Params) -> Result<Hasher, Error> {
        params.check()?;
        Ok(Hasher { params })
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The hash of an encoded image, its format recognised from its first
    /// bytes. A decoder panicking on a crafted file is caught and reported
    /// [`Error::Panicked`].
    pub fn hash(&self, data: &[u8]) -> Result<ImageHash, Error> {
        let format = Format::detect(data)
            .filter(|f| self.params.formats.contains(*f))
            .ok_or(Error::Unsupported)?;
        // The decoder counts the pixels it is given room for, and not the
        // coefficients it holds beside them, so those are charged here.
        if format == Format::Jpeg
            && let Some((pixels, coefficients)) = jpeg_holds(data)
            && pixels <= DECODE_MAX
            && pixels.saturating_add(coefficients) > self.params.max_decode_bytes
        {
            return Err(Error::TooLarge);
        }
        let gray = std::panic::catch_unwind(|| {
            let img = decode(data, format, self.params.max_decode_bytes)?;
            if img.width() == 0 || img.height() == 0 {
                return Err(Error::Undecodable);
            }
            // The decoded pixels and the grey copy made beside them are held
            // together: refused before the copy is allocated.
            let held = (img.as_bytes().len() as u64)
                .saturating_add(grey_copy_bytes(&img, self.params.grey));
            if held > self.params.max_decode_bytes {
                return Err(Error::TooLarge);
            }
            Ok(match self.params.grey {
                Grey::Bt601Float => gray_bt601(img),
                Grey::Pillow => gray_pillow(img, format),
            })
        })
        .unwrap_or(Err(Error::Panicked))?;
        self.hash_gray_image(gray)
    }

    /// The hash of 8-bit RGB pixels, row-major.
    pub fn hash_rgb8(&self, width: u32, height: u32, rgb: &[u8]) -> Result<ImageHash, Error> {
        self.hash_pixels(width, height, rgb, 3)
    }

    /// The hash of 8-bit RGBA pixels, row-major; alpha is ignored.
    pub fn hash_rgba8(&self, width: u32, height: u32, rgba: &[u8]) -> Result<ImageHash, Error> {
        self.hash_pixels(width, height, rgba, 4)
    }

    /// The hash of 8-bit grey pixels, row-major: only the resize and the DCT
    /// apply.
    pub fn hash_gray(&self, width: u32, height: u32, gray: &[u8]) -> Result<ImageHash, Error> {
        let img = GrayImage::from_raw(width, height, gray.to_vec())
            .filter(|_| width > 0 && height > 0)
            .ok_or(Error::InvalidParams(
                "pixel count does not match the dimensions",
            ))?;
        self.hash_gray_image(img)
    }

    fn hash_pixels(&self, w: u32, h: u32, px: &[u8], n: usize) -> Result<ImageHash, Error> {
        let want = (w as usize)
            .checked_mul(h as usize)
            .and_then(|p| p.checked_mul(n));
        if w == 0 || h == 0 || want != Some(px.len()) {
            return Err(Error::InvalidParams(
                "pixel count does not match the dimensions",
            ));
        }
        let luma = match self.params.grey {
            Grey::Bt601Float => luma_bt601,
            Grey::Pillow => pillow::l24,
        };
        let gray = px.chunks_exact(n).map(|p| luma(p[0], p[1], p[2])).collect();
        self.hash_gray_image(GrayImage::from_raw(w, h, gray).expect("one byte per pixel"))
    }

    /// Every entry point ends here: the resize is charged to
    /// `max_decode_bytes` with the grey buffer it starts from, before it
    /// allocates.
    fn hash_gray_image(&self, gray: GrayImage) -> Result<ImageHash, Error> {
        let p = &self.params;
        let side = p.side();
        let held = gray.as_raw().capacity() as u64;
        let work = resize_bytes(gray.width(), gray.height(), side, p.resize);
        if held.saturating_add(work) > p.max_decode_bytes {
            return Err(Error::TooLarge);
        }
        let small = resize(gray, side, p.resize);
        let n = side as usize;
        let block = match p.precision {
            Precision::F32 => {
                let mut v: Vec<f32> = small.iter().map(|&x| x as f32 / 255.0).collect();
                dct2d(&mut v, n);
                low_block(&v, n, p)
                    .iter()
                    .map(|&x| f64::from(x))
                    .collect::<Vec<_>>()
            }
            Precision::F64 => {
                let mut v: Vec<f64> = small.iter().map(|&x| f64::from(x)).collect();
                dct2d(&mut v, n);
                low_block(&v, n, p)
            }
        };
        let bits = match (p.threshold, p.precision) {
            // In `f32` the median is taken in `f32`, as ClamAV does.
            (Threshold::Median, Precision::F32) => {
                let b: Vec<f32> = block.iter().map(|&x| x as f32).collect();
                let m = median(&b);
                b.iter().map(|&x| x > m).collect()
            }
            (Threshold::Median, Precision::F64) => {
                let m = median(&block);
                block.iter().map(|&x| x > m).collect()
            }
            (Threshold::Mean, _) => {
                let m = block.iter().sum::<f64>() / block.len() as f64;
                block.iter().map(|&x| x > m).collect()
            }
        };
        Ok(ImageHash { bits })
    }
}

/// The hash block, row-major.
fn low_block<T: Copy>(v: &[T], n: usize, p: &Params) -> Vec<T> {
    let off = usize::from(!p.keep_dc);
    let h = p.hash_size as usize;
    (off..off + h)
        .flat_map(|r| v[r * n + off..r * n + off + h].iter().copied())
        .collect()
}

fn median<
    T: Copy + PartialOrd + std::ops::Add<Output = T> + std::ops::Div<Output = T> + From<u8>,
>(
    v: &[T],
) -> T {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let mid = s.len() / 2;
    if s.len().is_multiple_of(2) {
        (s[mid - 1] + s[mid]) / T::from(2)
    } else {
        s[mid]
    }
}

/// The most weights one output position of a filter of `support` source
/// pixels each side (in output pixels) takes from a line of `len`, for an
/// output of `side`.
fn taps(len: u64, side: u64, support: u64) -> u64 {
    len.min(
        support
            .saturating_mul(2)
            .saturating_mul(len.div_ceil(side))
            .saturating_add(2),
    )
}

/// The bytes [`resize`] allocates for a `w` by `h` grey image, not counting
/// the image itself: what each branch of `resize` makes, in the same order of
/// branches.
fn resize_bytes(w: u32, h: u32, side: u32, how: Resize) -> u64 {
    let (w, h, side) = (u64::from(w), u64::from(h), u64::from(side));
    let filter = match how {
        Resize::Pillow(f) => return pillow::resize_bytes(w, h, side, f),
        Resize::Lanczos3 if (w, h) != (side, side) => {
            return lanczos::resize_bytes(w, h, side);
        }
        Resize::Lanczos3 | Resize::Gaussian => 3,
        Resize::CatmullRom => 2,
        Resize::Triangle => 1,
        Resize::Nearest => 0,
    };
    let out = side * side;
    if (w, h) == (side, side) {
        return out;
    }
    // `image`'s vertical pass keeps `side` rows of `w` RGBA `f32`, whatever the
    // image's channels; the weights are one `Vec<f32>` that grows by pushes.
    let tmp = w.saturating_mul(side).saturating_mul(16);
    let ws = taps(w, side, filter)
        .max(taps(h, side, filter))
        .saturating_mul(8);
    tmp.saturating_add(ws).saturating_add(out)
}

fn resize(gray: GrayImage, side: u32, how: Resize) -> Vec<u8> {
    let filter = match how {
        Resize::Pillow(f) => {
            let (w, h) = (gray.width() as usize, gray.height() as usize);
            let g = pillow::Gray {
                width: w,
                height: h,
                pixels: gray.into_raw(),
            };
            return pillow::resize(&g, side as usize, side as usize, f).pixels;
        }
        // The crate's own resize, on a grey image, with the same bytes; a
        // size that does not change is left to the crate.
        Resize::Lanczos3 => {
            let (w, h) = gray.dimensions();
            if w > 0 && h > 0 && (w, h) != (side, side) {
                return lanczos::resize_lanczos3(gray.as_raw(), w, h, side);
            }
            FilterType::Lanczos3
        }
        Resize::CatmullRom => FilterType::CatmullRom,
        Resize::Gaussian => FilterType::Gaussian,
        Resize::Triangle => FilterType::Triangle,
        Resize::Nearest => FilterType::Nearest,
    };
    DynamicImage::ImageLuma8(gray)
        .resize_exact(side, side, filter)
        .into_luma8()
        .into_raw()
}

/// Decode with exav-render, within `max_alloc` bytes of pixels (at most
/// [`DECODE_MAX`]). An image that needs more than `max_alloc` is
/// [`Error::TooLarge`], unless `max_alloc` is already [`DECODE_MAX`] or more:
/// then it is past what ClamAV hashes and is [`Error::Undecodable`].
fn decode(data: &[u8], format: Format, max_alloc: u64) -> Result<DynamicImage, Error> {
    use exav_render::image::Error as E;
    exav_render::image::decode(data, format, max_alloc.min(DECODE_MAX))
        .map(dynamic)
        .map_err(|e| match e {
            E::TooLarge if max_alloc >= DECODE_MAX => Error::Undecodable,
            E::TooLarge => Error::TooLarge,
            E::Unsupported => Error::Unsupported,
            E::Panicked => Error::Panicked,
            _ => Error::Undecodable,
        })
}

/// What decoding a JPEG holds, read from its headers: the bytes of its pixels
/// (8-bit grey, else RGB) and the bytes of the DCT coefficients zune-jpeg
/// keeps for the whole image beside them, two for each sample padded to whole
/// MCUs. It keeps them for a progressive file and for a baseline one whose
/// first scan has fewer components than the frame, and none for any other.
/// When the walk read a frame and ends before a scan (a stray marker such as
/// TEM or RSTn between them stops it, and the decoder reads on), it is
/// charged as progressive, the worst case. `None` when there is no frame.
fn jpeg_holds(data: &[u8]) -> Option<(u64, u64)> {
    struct Frame {
        progressive: bool,
        height: u64,
        width: u64,
        /// Horizontal and vertical sampling factors of each component.
        samples: Vec<(u64, u64)>,
    }
    impl Frame {
        fn pixels(&self) -> u64 {
            self.width * self.height * if self.samples.len() == 1 { 1 } else { 3 }
        }
    }
    let mut frame: Option<Frame> = None;
    for seg in JpegSegments::new(&data, 2) {
        let body = data.get(seg.body..seg.end())?;
        match seg.marker {
            0xC0..=0xCF if ![0xC4, 0xC8, 0xCC].contains(&seg.marker) => {
                let n = usize::from(*body.get(5)?);
                let samples = body
                    .get(6..6 + 3 * n)?
                    .as_chunks::<3>()
                    .0
                    .iter()
                    .map(|c| (u64::from(c[1] >> 4), u64::from(c[1] & 15)))
                    .collect();
                frame = Some(Frame {
                    progressive: matches!(seg.marker, 0xC2 | 0xCA),
                    height: u64::from(u16::from_be_bytes([body[1], body[2]])),
                    width: u64::from(u16::from_be_bytes([body[3], body[4]])),
                    samples,
                });
            }
            0xDA => {
                let frame = frame.as_ref()?;
                if !frame.progressive && usize::from(*body.first()?) >= frame.samples.len() {
                    return Some((frame.pixels(), 0));
                }
                break;
            }
            _ => {}
        }
    }
    let frame = frame?;
    let h_max = frame.samples.iter().map(|s| s.0).max()?.max(1);
    let v_max = frame.samples.iter().map(|s| s.1).max()?.max(1);
    let blocks = frame.width.div_ceil(8 * h_max) * frame.height.div_ceil(8 * v_max) * 64;
    let padded: u64 = frame.samples.iter().map(|s| blocks * s.0 * s.1).sum();
    Some((frame.pixels(), 2 * padded))
}

/// The decoded samples as the `image` buffer of the same layout, moved, not
/// copied: the conversions below are the `image` crate's, which is what
/// ClamAV's hash is made of.
fn dynamic(p: Pixels) -> DynamicImage {
    let (w, h) = (p.width, p.height);
    let sized = "exav-render gives a buffer of its own size";
    match (p.channels, p.samples) {
        (Channels::Luma, Samples::U8(v)) => {
            DynamicImage::ImageLuma8(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::LumaAlpha, Samples::U8(v)) => {
            DynamicImage::ImageLumaA8(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgb, Samples::U8(v)) => {
            DynamicImage::ImageRgb8(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgba, Samples::U8(v)) => {
            DynamicImage::ImageRgba8(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Luma, Samples::U16(v)) => {
            DynamicImage::ImageLuma16(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::LumaAlpha, Samples::U16(v)) => {
            DynamicImage::ImageLumaA16(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgb, Samples::U16(v)) => {
            DynamicImage::ImageRgb16(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgba, Samples::U16(v)) => {
            DynamicImage::ImageRgba16(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgb, Samples::F32(v)) => {
            DynamicImage::ImageRgb32F(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        (Channels::Rgba, Samples::F32(v)) => {
            DynamicImage::ImageRgba32F(ImageBuffer::from_raw(w, h, v).expect(sized))
        }
        // No decoder gives grey floats; `image` has no buffer for them.
        (Channels::Luma | Channels::LumaAlpha, Samples::F32(v)) => {
            let n = if p.channels == Channels::Luma { 1 } else { 2 };
            let rgb = v.chunks_exact(n).flat_map(|s| [s[0]; 3]).collect();
            DynamicImage::ImageRgb32F(ImageBuffer::from_raw(w, h, rgb).expect(sized))
        }
    }
}

/// BT.601 luma, rounded half away from zero: not the `image` crate's
/// grayscale, which uses other coefficients.
fn luma_bt601(r: u8, g: u8, b: u8) -> u8 {
    (0.299_f32 * r as f32 + 0.587_f32 * g as f32 + 0.114_f32 * b as f32).round() as u8
}

/// The luma of each grey level as an RGB8 pixel repeating it.
fn grey_lut() -> [u8; 256] {
    std::array::from_fn(|v| luma_bt601(v as u8, v as u8, v as u8))
}

/// Largest strip of a non-RGB8 image converted to RGB8 at once.
const STRIP_BYTES: usize = 1024 * 1024;

/// Pixels converted at once by [`grey_in_place`].
const BLOCK: usize = 4096;

/// The pixels of `v`, `N` bytes each, turned into one byte each by `f`, in
/// place: a block is converted into a small buffer and copied back to the
/// front, so no second full-size copy is made and the loop has no overlap for
/// the compiler to worry about.
fn grey_in_place<const N: usize>(
    mut v: Vec<u8>,
    pixels: usize,
    f: impl Fn(&[u8; N]) -> u8,
) -> Vec<u8> {
    let mut buf = [0u8; BLOCK];
    let mut start = 0;
    while start < pixels {
        let n = BLOCK.min(pixels - start);
        // The block's output lands at `start..start + n`, below what is still
        // to be read from `N * (start + n)`.
        let src = v[N * start..N * (start + n)].as_chunks::<N>().0;
        for (o, p) in buf.iter_mut().zip(src) {
            *o = f(p);
        }
        v[start..start + n].copy_from_slice(&buf[..n]);
        start += n;
    }
    v.truncate(pixels);
    v.shrink_to_fit();
    v
}

/// What turning `img` grey allocates while `img` is still held: nothing for a
/// layout greyed in place (8-bit grey and RGB, and for [`Grey::Bt601Float`]
/// also grey with alpha and RGBA), else the grey pixels and what converts
/// them (a strip of rows, or for Pillow's floats the whole image as RGB8).
fn grey_copy_bytes(img: &DynamicImage, grey: Grey) -> u64 {
    let pixels = u64::from(img.width()) * u64::from(img.height());
    let bt601 = grey == Grey::Bt601Float;
    let in_place = match img {
        DynamicImage::ImageLuma8(_) | DynamicImage::ImageRgb8(_) => true,
        DynamicImage::ImageLumaA8(_) | DynamicImage::ImageRgba8(_) => bt601,
        _ => false,
    };
    if in_place {
        return 0;
    }
    match grey {
        Grey::Bt601Float => {
            let bpp = u64::from(img.color().bytes_per_pixel());
            let width = u64::from(img.width());
            let height = u64::from(img.height());
            let rows = (STRIP_BYTES as u64 / (width * bpp).max(1)).clamp(1, height);
            // The strip cropped, and converted to RGB8.
            pixels.saturating_add(rows.saturating_mul(width).saturating_mul(bpp + 3))
        }
        Grey::Pillow => match img {
            DynamicImage::ImageLumaA8(_)
            | DynamicImage::ImageRgba8(_)
            | DynamicImage::ImageLuma16(_)
            | DynamicImage::ImageLumaA16(_)
            | DynamicImage::ImageRgb16(_)
            | DynamicImage::ImageRgba16(_) => pixels,
            // The image converted whole to RGB8, then the grey pixels.
            _ => pixels.saturating_mul(4),
        },
    }
}

/// [`Grey::Bt601Float`] without a second full-size copy: an image of 8-bit
/// samples is turned grey in place, any other converted to RGB8 a strip of
/// rows at a time.
fn gray_bt601(img: DynamicImage) -> GrayImage {
    let (w, h) = (img.width(), img.height());
    let pixels = w as usize * h as usize;
    let other = match img {
        // Grey to RGB8 repeats the value, so each of the 256 has its luma
        // looked up.
        DynamicImage::ImageLuma8(g) => {
            let lut = grey_lut();
            let mut v = g.into_raw();
            for p in &mut v {
                *p = lut[usize::from(*p)];
            }
            return GrayImage::from_raw(w, h, v).expect("one byte per pixel");
        }
        DynamicImage::ImageLumaA8(ga) => {
            let lut = grey_lut();
            let v = grey_in_place::<2>(ga.into_raw(), pixels, |p| lut[usize::from(p[0])]);
            return GrayImage::from_raw(w, h, v).expect("one byte per pixel");
        }
        DynamicImage::ImageRgb8(rgb) => {
            let v = grey_in_place::<3>(rgb.into_raw(), pixels, |p| luma_bt601(p[0], p[1], p[2]));
            return GrayImage::from_raw(w, h, v).expect("one byte per pixel");
        }
        // The alpha is dropped by the conversion to RGB8.
        DynamicImage::ImageRgba8(rgba) => {
            let v = grey_in_place::<4>(rgba.into_raw(), pixels, |p| luma_bt601(p[0], p[1], p[2]));
            return GrayImage::from_raw(w, h, v).expect("one byte per pixel");
        }
        other => other,
    };
    // Converting to RGB8 goes pixel by pixel and does not depend on the colour
    // space (only a conversion to luma does), so a strip converts as it would
    // within the whole image.
    let row = w as usize * usize::from(other.color().bytes_per_pixel());
    let rows = (STRIP_BYTES / row.max(1)).max(1) as u32;
    let mut out = Vec::with_capacity(pixels);
    let mut y = 0;
    while y < h {
        let n = rows.min(h - y);
        let strip = other.crop_imm(0, y, w, n).to_rgb8();
        out.extend(strip.pixels().map(|p| luma_bt601(p[0], p[1], p[2])));
        y += n;
    }
    GrayImage::from_raw(w, h, out).expect("one byte per pixel")
}

/// [`Grey::Pillow`]: what Pillow's `convert("L")` gives from the mode its
/// decoder opens such a file as. 8-bit grey (`L`, and `1` as 0 and 255) is
/// kept, alpha is dropped (`la2l`), colour goes through `rgb2l` (a palette's
/// entries too, `p2l`), 16-bit grey (`I;16`) saturates at 255 (`I16L_L`), and
/// 16-bit colour or grey with alpha is unpacked to its high byte first
/// (`RGB;16B`, `LA;16B`), except from a PPM, whose samples Pillow scales as
/// `round(v / maxval * 255)`. Float images have no Pillow decoder to follow;
/// they go through the `image` crate's conversion to 8-bit RGB.
fn gray_pillow(img: DynamicImage, format: Format) -> GrayImage {
    #[cfg(feature = "pnm")]
    let ppm = format == Format::Pnm;
    #[cfg(not(feature = "pnm"))]
    let ppm = {
        let _ = format;
        false
    };
    // `PpmDecoder`: in `f64`, Python's round half to even. The `image` crate
    // gives a 16-bit PPM's samples as they are, so this is right for a maxval
    // of 65535; another maxval it has already rescaled.
    let ppm16 = |v: u16| (f64::from(v) / 65535.0 * 255.0).round_ties_even() as u8;
    let (w, h) = (img.width(), img.height());
    let v: Vec<u8> = match img {
        DynamicImage::ImageLuma8(i) => return i,
        DynamicImage::ImageLumaA8(i) => {
            i.as_raw().as_chunks::<2>().0.iter().map(|p| p[0]).collect()
        }
        DynamicImage::ImageRgb8(i) => {
            let mut v = i.into_raw();
            let n = v.len() / 3;
            for k in 0..n {
                v[k] = pillow::l24(v[3 * k], v[3 * k + 1], v[3 * k + 2]);
            }
            v.truncate(n);
            v.shrink_to_fit();
            v
        }
        DynamicImage::ImageRgba8(i) => i
            .as_raw()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| pillow::l24(p[0], p[1], p[2]))
            .collect(),
        DynamicImage::ImageLuma16(i) => i.as_raw().iter().map(|&v| v.min(255) as u8).collect(),
        DynamicImage::ImageLumaA16(i) => i
            .as_raw()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| (p[0] >> 8) as u8)
            .collect(),
        DynamicImage::ImageRgb16(i) if ppm => i
            .as_raw()
            .as_chunks::<3>()
            .0
            .iter()
            .map(|p| pillow::l24(ppm16(p[0]), ppm16(p[1]), ppm16(p[2])))
            .collect(),
        DynamicImage::ImageRgb16(i) => i
            .as_raw()
            .as_chunks::<3>()
            .0
            .iter()
            .map(|p| pillow::l24((p[0] >> 8) as u8, (p[1] >> 8) as u8, (p[2] >> 8) as u8))
            .collect(),
        DynamicImage::ImageRgba16(i) => i
            .as_raw()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| pillow::l24((p[0] >> 8) as u8, (p[1] >> 8) as u8, (p[2] >> 8) as u8))
            .collect(),
        other => other
            .to_rgb8()
            .pixels()
            .map(|p| pillow::l24(p[0], p[1], p[2]))
            .collect(),
    };
    GrayImage::from_raw(w, h, v).expect("one byte per pixel")
}

#[cfg(test)]
mod tests;
