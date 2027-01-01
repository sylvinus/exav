//! JPEG XL through zenjxl-decoder: the first frame, as 8-bit samples (grey with
//! alpha, or RGBA), in the decoder's output colour space. The decoder has no
//! CMS: for a picture to show, that space (a profile, or one named by number)
//! is converted to sRGB here, CMYK with its black channel included.

use zenjxl_decoder::api::{
    Error as JxlError, JxlDecoderLimits, JxlDecoderOptions, decode_with, read_header_with,
};
#[cfg(feature = "icc")]
use zenjxl_decoder::api::{
    ExtraChannel, JxlColorType, JxlDataFormat, JxlDecoder, JxlOutputBuffer, JxlPixelFormat,
    ProcessingResult, states,
};

use super::{Channels, Error, Pixels, Samples};

/// Most pixels of one image, whatever the memory: the decode costs time per
/// pixel (about 20 Mpx a second in a browser).
const MAX_PIXELS: u64 = 1 << 27;

/// What the decoder holds for a pixel while it works: the colour as three
/// floats, the 8-bit result, and for each extra channel a float and an 8-bit
/// plane (two are counted at least). Its own memory budget does not see all of
/// it, so the pixel count is what holds it.
fn bytes_per_pixel(extra_channels: usize) -> u64 {
    16 + 5 * extra_channels.max(2) as u64
}

/// Whether the decoder reads the headers of `data`, a bare codestream: it
/// does, or it stops at a limit or at the end of the data before it has read
/// them all.
#[cfg(feature = "qr")]
pub(super) fn has_header(data: &[u8]) -> bool {
    match read_header_with(data, JxlDecoderLimits::restrictive()) {
        Ok(_) | Err(JxlError::LimitExceeded { .. } | JxlError::OutOfBounds(_)) => true,
        Err(_) => false,
    }
}

pub(super) fn decode(data: &[u8], max_alloc: u64, colour: bool) -> Result<Pixels, Error> {
    let limit = max_alloc;
    let mut limits = JxlDecoderLimits::restrictive();
    // The decoder tracks what it allocates against this budget. The result
    // is 8 bits a sample and four samples a pixel at most.
    limits.max_memory_bytes = Some(limit);
    // Extra channels are held by the memory they take, not by their number.
    limits.max_extra_channels = None;
    limits.max_pixels = Some(MAX_PIXELS as usize);
    let failed = |e| match e {
        JxlError::LimitExceeded { .. } => Error::TooLarge,
        _ => Error::Undecodable,
    };
    let header = read_header_with(data, limits.clone()).map_err(failed)?;
    let per_pixel = bytes_per_pixel(header.info.extra_channels.len());
    limits.max_pixels = Some((limit / per_pixel).min(MAX_PIXELS) as usize);
    #[cfg(feature = "icc")]
    if colour
        && header.embedded_profile.is_cmyk()
        && let Some(profile) = header
            .embedded_profile
            .try_as_icc()
            .and_then(|icc| super::colour::Profile::new(&icc))
        && let Some(black) = header
            .info
            .extra_channels
            .iter()
            .position(|c| c.ec_type == ExtraChannel::Black)
    {
        limits.max_pixels = Some((limit / (per_pixel + CMYK_BYTES)).min(MAX_PIXELS) as usize);
        let mut options = JxlDecoderOptions::default();
        options.limits = limits;
        return cmyk(data, options, black, &profile);
    }
    let mut options = JxlDecoderOptions::default();
    options.limits = limits;
    let image = decode_with(data, options).map_err(failed)?;
    let (width, height) = (
        u32::try_from(image.width).map_err(|_| Error::Undecodable)?,
        u32::try_from(image.height).map_err(|_| Error::Undecodable)?,
    );
    let channels = if image.is_grayscale {
        Channels::LumaAlpha
    } else {
        Channels::Rgba
    };
    if image.channels != channels.count()
        || image.data.len() as u64 != u64::from(width) * u64::from(height) * channels.count() as u64
    {
        return Err(Error::Undecodable);
    }
    let pixels = Pixels {
        width,
        height,
        channels,
        samples: Samples::U8(image.data),
    };
    #[cfg(feature = "icc")]
    if colour {
        let profile = image
            .output_profile
            .try_as_icc()
            .and_then(|icc| super::colour::Profile::new(&icc));
        return Ok(super::colour::convert(pixels, profile.as_ref()));
    }
    #[cfg(not(feature = "icc"))]
    let _ = colour;
    Ok(pixels)
}

/// What [`cmyk`] holds for a pixel besides the decoder: the three inks and
/// alpha, the black, five samples to convert, and RGBA.
#[cfg(feature = "icc")]
const CMYK_BYTES: u64 = 4 + 1 + 5 + 4;

/// A CMYK picture with its black channel (extra channel `black`), which
/// `decode_with` drops, converted by `profile`.
#[cfg(feature = "icc")]
fn cmyk(
    data: &[u8],
    options: JxlDecoderOptions,
    black: usize,
    profile: &super::colour::Profile,
) -> Result<Pixels, Error> {
    let failed = |e| match e {
        JxlError::LimitExceeded { .. } => Error::TooLarge,
        _ => Error::Undecodable,
    };
    /// The state after a step that had all its input.
    fn done<T, U>(step: ProcessingResult<T, U>) -> Result<T, Error> {
        match step {
            ProcessingResult::Complete { result } => Ok(result),
            ProcessingResult::NeedsMoreInput { .. } => Err(Error::Undecodable),
        }
    }
    let mut input = data;
    let decoder = JxlDecoder::<states::Initialized>::new(options);
    let mut decoder = done(decoder.process(&mut input).map_err(failed)?)?;
    let info = decoder.basic_info().clone();
    let (width, height) = info.size;
    let alpha = info
        .extra_channels
        .iter()
        .position(|c| c.ec_type == ExtraChannel::Alpha);
    let u8_format = JxlDataFormat::U8 { bit_depth: 8 };
    decoder.set_pixel_format(JxlPixelFormat {
        color_type: JxlColorType::Rgba,
        color_data_format: Some(u8_format),
        // Alpha comes with the colour; the others in planes of their own.
        extra_channel_format: (0..info.extra_channels.len())
            .map(|i| (Some(i) != alpha).then_some(u8_format))
            .collect(),
    });
    let decoder = done(decoder.process(&mut input).map_err(failed)?)?;
    let size = width.checked_mul(height).ok_or(Error::TooLarge)?;
    let mut colour = vec![0u8; size.checked_mul(4).ok_or(Error::TooLarge)?];
    let planes = info.extra_channels.len() - usize::from(alpha.is_some());
    let mut extras = vec![vec![0u8; size]; planes];
    {
        let mut buffers: Vec<JxlOutputBuffer<'_>> =
            vec![JxlOutputBuffer::new(&mut colour, height, width * 4)];
        buffers.extend(
            extras
                .iter_mut()
                .map(|plane| JxlOutputBuffer::new(plane, height, width)),
        );
        done(decoder.process(&mut input, &mut buffers).map_err(failed)?)?;
    }
    let black = black - usize::from(alpha.is_some_and(|a| a < black));
    let black = extras.get(black).ok_or(Error::Undecodable)?;
    // JPEG XL has 0 for all the ink there is, a profile for none.
    let inks: Vec<u8> = colour
        .as_chunks::<4>()
        .0
        .iter()
        .zip(black)
        .flat_map(|(p, &k)| [255 - p[0], 255 - p[1], 255 - p[2], 255 - k, p[3]])
        .collect();
    let samples = profile.convert8(&inks, 5).ok_or(Error::Undecodable)?;
    Ok(Pixels {
        width: u32::try_from(width).map_err(|_| Error::Undecodable)?,
        height: u32::try_from(height).map_err(|_| Error::Undecodable)?,
        channels: Channels::Rgba,
        samples: Samples::U8(samples),
    })
}
