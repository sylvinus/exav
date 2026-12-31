//! The colour profile a picture carries, applied to show it. Only what
//! [`super::decode_any`] and a RAW preview give passes here: the hashed
//! samples keep the file's numbers, whatever the build. Without the `icc`
//! feature there is no profile.

use super::{Format, Pixels};

#[cfg(feature = "icc")]
pub(super) use exav_unpack::icc::{Space, ToSrgb as Profile};

#[cfg(not(feature = "icc"))]
pub(super) enum Profile {}

/// The profile a TIFF or a BMP carries, when it changes colours and is of the
/// space the file's samples are in.
#[cfg(feature = "icc")]
pub(super) fn profile(data: &[u8], format: Format) -> Option<Profile> {
    std::panic::catch_unwind(|| match format {
        Format::Tiff => super::tiff_view::profile(data),
        Format::Bmp => super::bmp_view::profile(data),
        _ => None,
    })
    .ok()?
}

#[cfg(not(feature = "icc"))]
pub(super) fn profile(_: &[u8], _: Format) -> Option<Profile> {
    None
}

/// The profile of a JPEG preview of a camera RAW file: the one in its APP2
/// segments, else Adobe RGB when its Exif (`file`'s, for a preview without one)
/// names that space by the interoperability index "R03" (DCF).
#[cfg(all(feature = "icc", feature = "raw"))]
pub(super) fn of_preview(jpeg: &[u8], file: impl FnOnce() -> Option<bool>) -> Option<Profile> {
    use exav_unpack::{JpegSegments, raw::tiff_header};
    let mut chunks: Vec<(u8, &[u8])> = Vec::new();
    let mut adobe = None;
    for segment in JpegSegments::new(&jpeg, 2) {
        let body = jpeg.get(segment.body..segment.end()).unwrap_or_default();
        match segment.marker {
            0xE1 => {
                if let Some(tiff) = body.strip_prefix(b"Exif\0\0")
                    && let Some(header) = tiff_header(&tiff, 0)
                {
                    adobe = adobe.or_else(|| names_adobe(tiff, header.le, header.first_ifd));
                }
            }
            // ICC.1 B.4: a sequence number from 1 and the number of chunks.
            0xE2 => {
                if let Some([number, _, chunk @ ..]) = body.strip_prefix(b"ICC_PROFILE\0") {
                    chunks.push((*number, chunk));
                }
            }
            _ => {}
        }
    }
    if !chunks.is_empty() {
        chunks.sort_by_key(|&(number, _)| number);
        let profile: Vec<u8> = chunks.iter().flat_map(|&(_, c)| c).copied().collect();
        return Profile::new(&profile).filter(|p| p.space() == Space::Rgb);
    }
    adobe
        .or_else(file)
        .filter(|&adobe| adobe)
        .and_then(|_| Profile::adobe_rgb())
}

/// Whether the interoperability directory of the TIFF structure `tiff`, whose
/// first directory is at `first`, names Adobe RGB. `None` without one.
#[cfg(all(feature = "icc", feature = "raw"))]
pub(super) fn names_adobe(tiff: &[u8], le: bool, first: usize) -> Option<bool> {
    /// The Exif directory, then its interoperability directory.
    const POINTERS: [u16; 2] = [0x8769, 0xA005];
    let open = |at| exav_unpack::raw::Dir::open(&tiff, 0, le, at, tiff.len());
    let mut dir = open(first)?;
    for tag in POINTERS {
        dir = open(dir.get(tag)?.u(0)? as usize)?;
    }
    Some(dir.get(1)?.text() == "R03")
}

/// Whether the profile converts CMYK, which has to be done before the samples
/// are made RGB.
pub(super) fn is_cmyk(profile: Option<&Profile>) -> bool {
    #[cfg(feature = "icc")]
    return profile.is_some_and(|p| p.space() == Space::Cmyk);
    #[cfg(not(feature = "icc"))]
    return profile.is_some();
}

/// CMYK samples of `bits` (8, or 16) converted by a CMYK `profile` to RGB
/// bytes: `values` has `stored` samples to a pixel, the inks first.
#[cfg(feature = "icc")]
pub(super) fn cmyk(
    values: &[u16],
    stored: usize,
    bits: u8,
    profile: Option<&Profile>,
) -> Option<Vec<u8>> {
    let profile = profile.filter(|p| p.space() == Space::Cmyk)?;
    let inks = values.chunks_exact(stored).flat_map(|p| &p[..4]);
    if bits > 8 {
        let inks: Vec<u16> = inks.copied().collect();
        let rgb = profile.convert16(&inks, 4)?;
        Some(rgb.into_iter().map(|v| (v >> 8) as u8).collect())
    } else {
        let inks: Vec<u8> = inks.map(|&v| v as u8).collect();
        profile.convert8(&inks, 4)
    }
}

#[cfg(not(feature = "icc"))]
pub(super) fn cmyk(_: &[u16], _: usize, _: u8, _: Option<&Profile>) -> Option<Vec<u8>> {
    None
}

/// Grey or RGB pixels, with or without alpha, converted by a profile of grey
/// or RGB. Pixels of another kind, and `f32` ones, stay as they are.
#[cfg(feature = "icc")]
pub(super) fn convert(mut pixels: Pixels, profile: Option<&Profile>) -> Pixels {
    use super::{Channels, Samples};

    let Some(profile) = profile else {
        return pixels;
    };
    let fits = matches!(
        (profile.space(), pixels.channels),
        (Space::Gray, Channels::Luma | Channels::LumaAlpha)
            | (Space::Rgb, Channels::Rgb | Channels::Rgba)
    );
    if !fits {
        return pixels;
    }
    let n = pixels.channels.count();
    let converted = std::panic::catch_unwind(|| match &pixels.samples {
        Samples::U8(v) => profile.convert8(v, n).map(Samples::U8),
        Samples::U16(v) => profile.convert16(v, n).map(Samples::U16),
        Samples::F32(_) => None,
    });
    if let Ok(Some(samples)) = converted {
        pixels.samples = samples;
    }
    pixels
}

#[cfg(not(feature = "icc"))]
pub(super) fn convert(pixels: Pixels, _: Option<&Profile>) -> Pixels {
    pixels
}

#[cfg(all(test, feature = "icc"))]
pub(super) mod tests;
