use crate::hayro::syntax::object::Dict;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::JBIG2_GLOBALS;
use crate::hayro::syntax::object::stream::{ImageColorSpace, ImageData, ImageDecodeParams};
use alloc::vec::Vec;
use hayro_jbig2::{CancelHandle, DecodeError, DecodeSettings, Globals, Page, PageBitmap};

/// Decodes to rows of one bit a pixel, 0 for black.
pub(crate) fn decode(
    data: &[u8],
    params: &Dict<'_>,
    image_params: &ImageDecodeParams,
) -> Option<ImageData> {
    let globals = params
        .get::<Stream<'_>>(JBIG2_GLOBALS)
        .and_then(|g| g.decoded_data().ok());
    let unread = globals.is_none() && params.contains_key(JBIG2_GLOBALS);
    let settings = DecodeSettings {
        strict: true,
        memory_limit: image_params.memory_limit,
        cancel: image_params
            .stop
            .clone()
            .map(|stop| CancelHandle::new(move || stop())),
    };
    let (bitmap, damaged) = page(data, globals.as_deref(), unread, settings)?;

    let width = bitmap.width() as usize;
    let row_bytes = width.div_ceil(8);
    let mut packed = Vec::with_capacity(row_bytes * bitmap.height() as usize);
    let padding_mask = !0_u8 << ((8 - width % 8) % 8);

    for row in bitmap.rows() {
        // JBIG2 uses 1 for black, PDF uses 0.
        packed.extend(bytes(row, row_bytes).map(|byte| !byte));

        if let Some(last) = packed.last_mut() {
            *last &= padding_mask;
        }
    }

    Some(ImageData {
        data: packed,
        alpha: None,
        color_space: Some(ImageColorSpace::Gray),
        bits_per_component: 1,
        width: bitmap.width(),
        height: bitmap.height(),
        damaged,
    })
}

/// The page of `data`, and whether it is damaged: the decoder passes over what
/// it cannot read without a word, so it is first asked to refuse that.
fn page(
    data: &[u8],
    globals: Option<&[u8]>,
    unread: bool,
    mut settings: DecodeSettings,
) -> Option<(PageBitmap, bool)> {
    if !unread {
        let strict = || {
            // The end of a line before `endstream` can be in the data.
            let data = without_newline(data)
                .find(|data| Page::new_embedded(data, None, &settings).is_ok())
                .unwrap_or(data);
            let mut shared = None;
            for globals in globals.into_iter().flat_map(without_newline) {
                shared = Some(Globals::new(globals, &settings));
                if matches!(shared, Some(Ok(_))) {
                    break;
                }
            }
            let shared = shared.transpose()?;
            Page::new_embedded(data, shared.as_ref(), &settings)?.decode()
        };
        match strict() {
            Ok(bitmap) => return Some((bitmap, false)),
            Err(DecodeError::Cancelled | DecodeError::MemoryLimitExceeded) => return None,
            Err(_) => {}
        }
    }
    settings.strict = false;
    let shared = globals.and_then(|globals| Globals::new(globals, &settings).ok());
    let page = Page::new_embedded(data, shared.as_ref(), &settings).ok()?;
    Some((page.decode().ok()?, true))
}

/// `data`, then without the end of line it ends with, a byte at a time.
fn without_newline(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::successors(Some(data), |data| match data {
        [rest @ .., b'\r' | b'\n'] => Some(rest),
        _ => None,
    })
    .take(3)
}

/// The size of the page, read from the segment headers alone.
pub(crate) fn frame(data: &[u8]) -> Option<(u32, u32)> {
    let page = Page::new_embedded(data, None, &DecodeSettings::default()).ok()?;
    Some((page.width(), page.height()))
}

fn bytes(row: &[u32], len: usize) -> impl Iterator<Item = u8> + '_ {
    row.iter().flat_map(|word| word.to_be_bytes()).take(len)
}
