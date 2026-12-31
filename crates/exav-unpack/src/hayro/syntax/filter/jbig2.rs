//! JBIG2 pictures, by `crate::jbig2`.

use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::JBIG2_GLOBALS;
use crate::hayro::syntax::object::stream::{ImageColorSpace, ImageData, ImageDecodeParams};
use crate::jbig2::{CancelHandle, Embedded, How, embedded};

pub use crate::jbig2::frame;

/// Decodes to rows of one bit a pixel, 0 for black.
pub fn decode(
    data: &[u8],
    params: &Dict<'_>,
    image_params: &ImageDecodeParams,
) -> Option<ImageData> {
    let globals = params
        .get::<Stream<'_>>(JBIG2_GLOBALS)
        .and_then(|g| g.decoded_data().ok());
    let stream = Embedded {
        data,
        globals: globals.as_deref(),
        globals_unread: globals.is_none() && params.contains_key(JBIG2_GLOBALS),
    };
    let how = How {
        tolerant: true,
        size: None,
        max_bytes: image_params.memory_limit.map(|max| max as u64),
        max_region_pixels: None,
        stop: image_params
            .stop
            .clone()
            .map(|stop| CancelHandle::new(move || stop())),
    };
    let rows = embedded(stream, &how).ok()?;
    Some(ImageData {
        data: rows.data,
        alpha: None,
        color_space: Some(ImageColorSpace::Gray),
        bits_per_component: 1,
        width: rows.width,
        height: rows.height,
        damaged: rows.damaged,
    })
}
