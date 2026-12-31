//! JBIG2: the first page of a file (T.88 Annex D.1 and D.2), as 8-bit grey,
//! black 0 and white 255, and the streams of a PDF (Annex D.3), by exav-unpack's
//! reader.

use exav_unpack::jbig2::{CancelHandle, DecodeError, DecodeSettings, File, region_pixels};

use super::{Channels, Error, How, Pixels, Samples, passed, within};

pub(super) fn decode(data: &[u8], max_alloc: u64, how: How) -> Result<Pixels, Error> {
    let settings = DecodeSettings {
        strict: how.strict,
        // The checks below refuse a file before it is decoded; the decoder's
        // own count covers what they do not see.
        memory_limit: Some(usize::try_from(max_alloc).unwrap_or(usize::MAX)),
        cancel: how
            .deadline
            .map(|_| CancelHandle::new(move || passed(how.deadline))),
    };
    let file = File::new(data, &settings).map_err(|_| Error::Undecodable)?;
    let image = file.page(0).ok_or(Error::Undecodable)?;
    let (width, height) = (image.width(), image.height());
    let pixels = u64::from(width) * u64::from(height);
    // The segments follow the header; bit 0 of its flags is the sequential
    // organisation.
    let flags = data.get(8).copied().unwrap_or(0);
    let segments = data
        .get(if flags & 2 != 0 { 9 } else { 13 }..)
        .unwrap_or_default();
    let (regions, region_bytes) = region_pixels(segments, flags & 1 == 0, Some(image.number()));
    // Decoding a region costs time per pixel, whatever the memory its bitmap
    // takes, so the declared pixels are charged at a byte each as well.
    within(regions, max_alloc)?;
    // The page bitmap (rows of 32-bit words) and the region bitmaps, and the
    // bytes the page is unpacked into.
    let bitmap = u64::from(width).div_ceil(32) * 4 * u64::from(height);
    within(
        pixels.saturating_add(bitmap).saturating_add(region_bytes),
        max_alloc,
    )?;
    let bitmap = image.decode().map_err(why)?;
    let samples = bitmap.data_u8().map_err(|_| Error::Undecodable)?;
    if samples.len() as u64 != pixels {
        return Err(Error::Undecodable);
    }
    Ok(Pixels {
        width,
        height,
        channels: Channels::Luma,
        samples: Samples::U8(samples),
    })
}

fn why(e: DecodeError) -> Error {
    match e {
        DecodeError::Cancelled => Error::OutOfTime,
        _ => Error::Undecodable,
    }
}

/// The page of a PDF's stream as `height` rows of `width` bits (the image
/// dictionary's size), 1 for white. A stream that breaks the specification, such
/// as a text region whose symbols are missing, is an error, as is one still
/// decoding at the deadline.
#[cfg(feature = "raster")]
pub(super) fn embedded(
    data: &[u8],
    width: u32,
    height: u32,
    globals: Option<&[u8]>,
    max_alloc: u64,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<u8>, Error> {
    use exav_unpack::jbig2::{self, Embedded};

    let stream = Embedded {
        data,
        globals,
        globals_unread: false,
    };
    let how = jbig2::How {
        tolerant: false,
        size: Some((width, height)),
        max_bytes: Some(max_alloc),
        // A byte a pixel, and never more than `DECODE_MAX`, whatever the budget.
        max_region_pixels: Some(max_alloc.min(super::DECODE_MAX)),
        stop: deadline.map(|_| CancelHandle::new(move || passed(deadline))),
    };
    match jbig2::embedded(stream, &how) {
        Ok(rows) => Ok(rows.data),
        Err(jbig2::Error::TooLarge) => Err(Error::TooLarge),
        Err(jbig2::Error::Decode(e)) => Err(why(e)),
    }
}
