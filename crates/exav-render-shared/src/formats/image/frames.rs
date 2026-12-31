//! The pictures of an image file that holds several, one after the other:
//! the frames of a GIF, of an animated PNG and of an animated WebP, composed
//! as they are shown, and the entries of an ICO or CUR file. For the QR
//! search, which reads every one of them; [`decode_any`](super::decode_any)
//! shows the first.

use std::io::Cursor;

use image::{AnimationDecoder, DynamicImage, ImageDecoder};

use super::{DECODE_MAX, Error, Format, Pixels};

/// How far [`each`] got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reached {
    /// Pictures given to the caller.
    pub frames: usize,
    /// There were more than `max`: the one after the last given was found
    /// (read, to know it was there), and not given.
    pub more: bool,
}

/// What a decoder that lost a frame says of it.
fn error(e: image::ImageError, limit: u64) -> Error {
    match e {
        image::ImageError::Limits(_) if limit < DECODE_MAX => Error::TooLarge,
        _ => Error::Undecodable,
    }
}

fn pixels(frame: image::Frame) -> Pixels {
    Pixels::from_dynamic(DynamicImage::ImageRgba8(frame.into_buffer()))
}

/// Gives `each` the pictures of `data`, in order, until it says stop or
/// `max` have been given (`None`: all). Each is decoded within `max_alloc`
/// bytes (at most [`DECODE_MAX`]), one at a time. `None` when the file is not
/// of a format that holds several (a PNG or a WebP that is not animated is
/// not), or does not start as one.
pub fn each(
    data: &[u8],
    max_alloc: u64,
    max: Option<usize>,
    give: &mut dyn FnMut(Result<Pixels, Error>) -> bool,
) -> Option<Reached> {
    // A cursor file is read as the icon file it is laid out as.
    #[cfg(feature = "ico")]
    if Format::detect(data).is_none()
        && super::ico_view::is_directory(data, 2)
        && let Some(icon) = super::ico_view::cursor_as_icon(data)
    {
        return each(&icon, max_alloc, max, give);
    }
    let limit = max_alloc.min(DECODE_MAX);
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(limit);
    // As a browser reads a GIF, passing over the extensions it does not know.
    let seen = if Format::detect(data) == Some(Format::Gif) {
        super::gif_view::known_blocks(data)
    } else {
        std::borrow::Cow::Borrowed(data)
    };
    let data: &[u8] = &seen;
    let frames: Box<dyn Iterator<Item = Result<Pixels, Error>> + '_> = match Format::detect(data)? {
        Format::Gif => {
            let mut d = image::codecs::gif::GifDecoder::new(Cursor::new(data)).ok()?;
            d.set_limits(limits).ok()?;
            Box::new(
                d.into_frames()
                    .map(move |f| f.map(pixels).map_err(|e| error(e, limit))),
            )
        }
        Format::Png => {
            let d = image::codecs::png::PngDecoder::with_limits(Cursor::new(data), limits).ok()?;
            if !d.is_apng().ok()? {
                return None;
            }
            Box::new(
                d.apng()
                    .ok()?
                    .into_frames()
                    .map(move |f| f.map(pixels).map_err(|e| error(e, limit))),
            )
        }
        #[cfg(feature = "webp")]
        Format::Webp => {
            let mut d = image::codecs::webp::WebPDecoder::new(Cursor::new(data)).ok()?;
            if !d.has_animation() {
                return None;
            }
            d.set_limits(limits).ok()?;
            Box::new(
                d.into_frames()
                    .map(move |f| f.map(pixels).map_err(|e| error(e, limit))),
            )
        }
        #[cfg(feature = "ico")]
        Format::Ico => {
            let entries = super::ico_view::entries(data, usize::MAX).ok()?;
            Box::new(
                entries
                    .into_iter()
                    .map(move |e| super::ico_view::decode_entry(data, &e, max_alloc)),
            )
        }
        _ => return None,
    };
    let mut given = 0;
    for frame in frames {
        if max.is_some_and(|m| given >= m) {
            return Some(Reached {
                frames: given,
                more: true,
            });
        }
        given += 1;
        if !give(frame) {
            break;
        }
    }
    Some(Reached {
        frames: given,
        more: false,
    })
}

/// Why a file is not read whole although [`each`] and the decoders give its
/// first picture: it holds pictures past the first that no reader here takes
/// out (the frames of a JPEG XL animation, the pages of a JBIG2 file after the
/// first). `None` for any other file.
pub fn unread_past_first(data: &[u8]) -> Option<&'static str> {
    match Format::detect(data)? {
        #[cfg(feature = "jxl")]
        Format::Jxl => {
            use zenjxl_decoder::api::{JxlDecoderLimits, read_header_with};
            let mut limits = JxlDecoderLimits::restrictive();
            // As the decode, which takes any number of them.
            limits.max_extra_channels = None;
            let info = read_header_with(data, limits).ok()?;
            info.info.animation.is_some().then_some(
                "QR codes: the frames of a JPEG XL animation past the first are not read",
            )
        }
        #[cfg(feature = "jbig2")]
        Format::Jbig2 => {
            use exav_unpack::jbig2::{DecodeSettings, File};

            let file = File::new(data, &DecodeSettings::default()).ok()?;
            (file.page_count() > 1)
                .then_some("QR codes: the pages of a JBIG2 file past the first are not read")
        }
        _ => None,
    }
}
