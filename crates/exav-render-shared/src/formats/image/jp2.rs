//! JPEG 2000 through hayro-jpeg2000, which gives 8-bit samples.

#[cfg(feature = "icc")]
use hayro_jpeg2000::ComponentData;
use hayro_jpeg2000::{
    CancelHandle, ColorSpace, DecodeError, DecodeSettings, DecoderContext, Image,
};

use super::{Channels, Error, How, Pixels, Samples, cmyk_to_rgb, passed, within};

pub(super) fn decode(data: &[u8], max_alloc: u64, how: How) -> Result<Pixels, Error> {
    let headers = exav_unpack::jp2::headers(data);
    if headers.too_many_tiles {
        return Err(Error::Undecodable);
    }
    let settings = DecodeSettings {
        strict: how.strict,
        cancel: how
            .deadline
            .map(|_| CancelHandle::new(move || passed(how.deadline))),
        ..DecodeSettings::default()
    };
    let readable = exav_unpack::jp2::esycc_as_sycc(data);
    let image = Image::new(&readable, &settings).map_err(|_| Error::Undecodable)?;
    let (mut width, mut height) = (image.width(), image.height());
    // A picture to show has the shape of its image area; the hashed one keeps
    // the decoder's size.
    let stretch = Subsampled::of(data)
        .filter(|s| how.shown && s.component_size() == (width, height) && width > 0 && height > 0);
    if let Some(s) = &stretch {
        (width, height) = s.image_size();
    }
    let colour = u64::from(image.color_space().num_channels());
    let channels = colour + u64::from(image.has_alpha());
    within(
        headers.decoder_bytes(u64::from(width) * u64::from(height), channels),
        max_alloc,
    )?;
    let grey_bands = enumerated_colourspace(data) == Some(GREYSCALE);
    let failed = |e| match e {
        DecodeError::Cancelled => Error::OutOfTime,
        _ => Error::Undecodable,
    };
    let mut context = DecoderContext::default();
    let decoded = image.decode(&mut context).map_err(failed)?;
    // The profile of the colour box, or the one the decoder puts in the place
    // of an enumerated colour space (CIELab, ROMM-RGB).
    #[cfg(feature = "icc")]
    let profile = match image.color_space() {
        ColorSpace::Icc { profile, .. } if how.colour => {
            super::colour::Profile::new(profile).filter(|p| p.space().channels() as u64 == colour)
        }
        _ => None,
    };
    // Samples of more than 8 bits are converted before they are narrowed.
    #[cfg(feature = "icc")]
    if let Some(profile) = &profile
        && stretch.is_none()
        && decoded.components().iter().any(|c| c.bit_depth() > 8)
    {
        let pixels = u64::from(width) * u64::from(height);
        within(pixels.saturating_mul(channels * 4), max_alloc)?;
        let wide = wide_samples(decoded.components());
        let samples = profile
            .convert16(&wide, channels as usize)
            .ok_or(Error::Undecodable)?;
        let alpha = image.has_alpha();
        return profiled(width, height, profile, alpha, Samples::U16(samples));
    }
    let mut data = decoded
        .data_u8()
        .map_err(|_| failed(DecodeError::Cancelled))?;
    if let Some(s) = &stretch {
        let per_pixel = channels as usize;
        let (w, h) = s.component_size();
        if data.len() as u64 != u64::from(w) * u64::from(h) * channels || per_pixel == 0 {
            return Err(Error::Undecodable);
        }
        data = s.stretch(&data, per_pixel);
    }
    let alpha = image.has_alpha();
    #[cfg(feature = "icc")]
    if let Some(profile) = &profile {
        let samples = profile
            .convert8(&data, channels as usize)
            .ok_or(Error::Undecodable)?;
        return profiled(width, height, profile, alpha, Samples::U8(samples));
    }
    // The decoder takes four components of a bare codestream, which states no
    // colour, for colour and alpha.
    if how.shown && channels == 4 && unlike_components(&readable) {
        let grey = data.as_chunks::<4>().0.iter().map(|p| p[0]).collect();
        return Ok(Pixels {
            width,
            height,
            channels: Channels::Luma,
            samples: Samples::U8(grey),
        });
    }
    let (channels, samples) = match (image.color_space(), colour, alpha) {
        // Four bands under a greyscale colour box (GDAL's multi-band files)
        // are not CMYK: the first is shown, as for a multi-band TIFF.
        (ColorSpace::CMYK, 4, false) if grey_bands => (
            Channels::Luma,
            data.as_chunks::<4>().0.iter().map(|p| p[0]).collect(),
        ),
        (ColorSpace::CMYK, _, _) | (ColorSpace::Icc { .. }, 4, _) => (
            if alpha { Channels::Rgba } else { Channels::Rgb },
            cmyk_to_rgb(&data, alpha),
        ),
        (_, 1, false) => (Channels::Luma, data),
        (_, 1, true) => (Channels::LumaAlpha, data),
        (_, 3, false) => (Channels::Rgb, data),
        (_, 3, true) => (Channels::Rgba, data),
        // A two-component image with no colour specification.
        (ColorSpace::Unknown { .. }, 2, false) => (Channels::LumaAlpha, data),
        _ => return Err(Error::Undecodable),
    };
    if samples.len() as u64 != u64::from(width) * u64::from(height) * channels.count() as u64 {
        return Err(Error::Undecodable);
    }
    Ok(Pixels {
        width,
        height,
        channels,
        samples: Samples::U8(samples),
    })
}

/// The components interleaved, each over the whole 16-bit range.
#[cfg(feature = "icc")]
fn wide_samples(components: &[ComponentData]) -> Vec<u16> {
    let pixels = components.iter().map(|c| c.samples().len()).min();
    let mut out = vec![0; pixels.unwrap_or(0) * components.len()];
    for (i, component) in components.iter().enumerate() {
        let max = (1u32 << component.bit_depth().min(31)) - 1;
        let scale = 65535.0 / max.max(1) as f32;
        let to = out.iter_mut().skip(i).step_by(components.len());
        for (to, &v) in to.zip(component.samples()) {
            *to = (v * scale + 0.5) as u16;
        }
    }
    out
}

/// The pixels of samples a profile converted.
#[cfg(feature = "icc")]
fn profiled(
    width: u32,
    height: u32,
    profile: &super::colour::Profile,
    alpha: bool,
    samples: Samples,
) -> Result<Pixels, Error> {
    let channels = match (profile.space().converted(), alpha) {
        (1, false) => Channels::Luma,
        (1, true) => Channels::LumaAlpha,
        (_, false) => Channels::Rgb,
        (_, true) => Channels::Rgba,
    };
    let len = match &samples {
        Samples::U8(v) => v.len(),
        Samples::U16(v) => v.len(),
        Samples::F32(v) => v.len(),
    };
    if len as u64 != u64::from(width) * u64::from(height) * channels.count() as u64 {
        return Err(Error::Undecodable);
    }
    Ok(Pixels {
        width,
        height,
        channels,
        samples,
    })
}

/// Whether a bare codestream's four components differ in depth or sampling,
/// as an alpha beside red, green and blue does not. `data` that is not a bare
/// codestream is no such thing. (SIZ, T.800 A.5.1: `Csiz` at byte 40, then
/// `Ssiz`, `XRsiz`, `YRsiz` of each component.)
fn unlike_components(data: &[u8]) -> bool {
    data.starts_with(&[0xFF, 0x4F, 0xFF, 0x51])
        && data.get(40..42) == Some(&[0, 4])
        && data.get(42..54).is_some_and(|c| {
            let c = c.as_chunks::<3>().0;
            c.iter().any(|&v| v != c[0])
        })
}

/// An image whose components are all subsampled alike, which hayro-jpeg2000
/// decodes at their size: how to bring its pixels to the image's (T.800 B.2,
/// B.3).
struct Subsampled {
    /// The image area on the reference grid: its first point, and its end.
    from: [u32; 2],
    to: [u32; 2],
    /// The subsampling, across and down.
    by: [u32; 2],
}

impl Subsampled {
    /// Of a JP2 file or a bare codestream; `None` for any other image.
    fn of(data: &[u8]) -> Option<Subsampled> {
        const SOC_SIZ: &[u8] = &[0xFF, 0x4F, 0xFF, 0x51];
        let codestream = if data.starts_with(SOC_SIZ) {
            data
        } else {
            boxes(data).find(|(kind, _)| *kind == b"jp2c")?.1
        };
        // Lsiz, Rsiz, Xsiz, Ysiz, XOsiz, YOsiz, the tiles in 16 bytes, Csiz,
        // then Ssiz, XRsiz and YRsiz of each component (T.800 A.5.1).
        let siz = codestream.strip_prefix(SOC_SIZ)?;
        let be32 = |at: usize| {
            let bytes = siz.get(at..at + 4)?.try_into().ok()?;
            Some(u32::from_be_bytes(bytes))
        };
        let (to, from) = ([be32(4)?, be32(8)?], [be32(12)?, be32(16)?]);
        let count = usize::from(u16::from_be_bytes(siz.get(36..38)?.try_into().ok()?));
        let components = siz.get(38..38 + 3 * count)?.as_chunks::<3>().0;
        let &[_, dx, dy] = components.first()?;
        let alike = components.iter().all(|c| c[1..] == [dx, dy]);
        let empty = to[0] <= from[0] || to[1] <= from[1];
        (alike && !empty && dx > 0 && dy > 0 && (dx, dy) != (1, 1)).then_some(Subsampled {
            from,
            to,
            by: [dx.into(), dy.into()],
        })
    }

    fn component_size(&self) -> (u32, u32) {
        let along = |axis: usize| self.to[axis].div_ceil(self.by[axis]) - self.first(axis);
        (along(0), along(1))
    }

    fn image_size(&self) -> (u32, u32) {
        (self.to[0] - self.from[0], self.to[1] - self.from[1])
    }

    /// The first sample of the components, on their own grid.
    fn first(&self, axis: usize) -> u32 {
        self.from[axis].div_ceil(self.by[axis])
    }

    /// `pixels`, `per_pixel` bytes each at the components' size, at the
    /// image's: each place takes the sample that covers it on the reference
    /// grid. Both sizes are not empty.
    fn stretch(&self, pixels: &[u8], per_pixel: usize) -> Vec<u8> {
        let (width, height) = self.component_size();
        let places = |axis: usize, size: u32| -> Vec<usize> {
            (self.from[axis]..self.to[axis])
                .map(|i| {
                    let sample = (i / self.by[axis]).saturating_sub(self.first(axis));
                    sample.min(size - 1) as usize
                })
                .collect()
        };
        let (columns, rows) = (places(0, width), places(1, height));
        let line_len = width as usize * per_pixel;
        let mut out = Vec::with_capacity(columns.len() * rows.len() * per_pixel);
        for row in rows {
            let line = &pixels[row * line_len..][..line_len];
            for &c in &columns {
                out.extend_from_slice(&line[c * per_pixel..][..per_pixel]);
            }
        }
        out
    }
}

/// The boxes of `data`: type and contents.
fn boxes(data: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let mut at = 0;
    std::iter::from_fn(move || {
        let head = data.get(at..at + 8)?;
        let len = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let (start, end) = match len {
            0 => (at + 8, data.len()),
            1 => {
                let big = data.get(at + 8..at + 16)?;
                let len = u64::from_be_bytes(big.try_into().ok()?);
                (at + 16, at.checked_add(usize::try_from(len).ok()?)?)
            }
            _ => (at + 8, at.checked_add(len)?),
        };
        let body = data.get(start..end.min(data.len()))?;
        at = end.max(start);
        Some((&head[4..8], body))
    })
}

/// The enumerated colour space for greyscale in a colour box.
const GREYSCALE: u32 = 17;

/// The enumerated colour space of a JP2 file's colour box (method 1).
fn enumerated_colourspace(data: &[u8]) -> Option<u32> {
    let (_, header) = boxes(data).find(|(t, _)| *t == b"jp2h")?;
    let (_, colour) = boxes(header).find(|(t, _)| *t == b"colr")?;
    match colour {
        [1, _, _, e @ ..] => Some(u32::from_be_bytes(e.get(..4)?.try_into().ok()?)),
        _ => None,
    }
}
