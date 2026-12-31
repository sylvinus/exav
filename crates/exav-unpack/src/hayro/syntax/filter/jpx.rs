//! JPEG 2000 pictures.

use crate::hayro::syntax::bit_reader::{BitWriter, bit_mask};
use crate::hayro::syntax::object::stream::{ImageColorSpace, ImageData, ImageDecodeParams};
use crate::jp2::{Headers, esycc_as_sycc};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use hayro_jpeg2000::DecodeSettings;

impl ImageColorSpace {
    /// The components of a sample.
    pub fn num_components(&self) -> u8 {
        match self {
            Self::Gray => 1,
            Self::Rgb => 3,
            Self::Cmyk => 4,
            Self::Unknown(num) => *num,
        }
    }

    fn of(num: u8) -> Self {
        match num {
            1 => Self::Gray,
            3 => Self::Rgb,
            4 => Self::Cmyk,
            num => Self::Unknown(num),
        }
    }
}

/// Of the decoder's checks, one in this many asks whether to stop.
const ASK_EVERY: u32 = 64;

/// `stop`, asked at the first check and then every [`ASK_EVERY`]th: the decoder
/// checks for each code block and row, and asking reads a clock. A yes is
/// asked for again at the next check.
fn sparsely(stop: impl Fn() -> bool + Send + Sync) -> impl Fn() -> bool + Send + Sync {
    let checks = AtomicU32::new(0);
    move || {
        let at = checks.load(Ordering::Relaxed);
        if at.is_multiple_of(ASK_EVERY) && stop() {
            return true;
        }
        checks.store(at.wrapping_add(1), Ordering::Relaxed);
        false
    }
}

/// The image as `params` has it decoded; only its headers are read.
fn open<'a>(
    data: &'a [u8],
    headers: &Headers,
    params: &ImageDecodeParams,
) -> Option<hayro_jpeg2000::Image<'a>> {
    let settings = DecodeSettings {
        resolve_palette_indices: !params.is_indexed,
        strict: false,
        target_resolution: params.target_dimension,
        cancel: params
            .stop
            .clone()
            .map(|stop| hayro_jpeg2000::CancelHandle::new(sparsely(move || stop()))),
    };

    // A codestream with other components than the PDF says, an alpha aside,
    // has the ones it stores.
    params
        .num_components
        .filter(|&channels| {
            let stored = headers.components;
            let channels = u16::from(channels);
            !params.is_indexed && (stored == channels || stored == channels + 1)
        })
        .and_then(|channels| hayro_jpeg2000::Image::from_codestream(data, channels, &settings).ok())
        .or_else(|| hayro_jpeg2000::Image::new(data, &settings).ok())
}

/// The width and height a decode with `params` would give, and the channels it
/// would hold, read from the headers alone.
pub fn frame(
    data: &[u8],
    headers: &Headers,
    params: &ImageDecodeParams,
) -> Option<(u32, u32, u16)> {
    let data = esycc_as_sycc(data);
    let image = open(&data, headers, params)?;
    let channels = u16::from(image.color_space().num_channels()) + u16::from(image.has_alpha());
    // A palette makes other channels than the ones stored.
    let channels = channels.max(headers.components);
    Some((image.width(), image.height(), channels))
}

/// Decodes the picture. The colour channels are as many as `params` asks for,
/// or the ones the file has when these are a space of their own: grey, RGB or
/// CMYK.
pub fn decode(data: &[u8], headers: &Headers, params: &ImageDecodeParams) -> Option<ImageData> {
    let data = esycc_as_sycc(data);
    let image = open(&data, headers, params)?;

    let width = image.width();
    let height = image.height();
    let bpc = if params.is_indexed {
        image.original_bit_depth()
    } else {
        8
    };
    let stored = image.color_space().num_channels();
    let total = usize::from(stored) + usize::from(image.has_alpha());
    let want = params.num_components.filter(|&want| want > 0);
    let (colour, has_alpha) = match want {
        // All of them are colours, though the file calls one an alpha.
        Some(want) if usize::from(want) == total => (want, false),
        Some(want) if want < stored && !matches!(stored, 3 | 4) => (want, image.has_alpha()),
        _ => {
            let own = match stored {
                1 | 3 | 4 => stored,
                n if want == Some(n) => n,
                2 => 1,
                _ => 3,
            };
            (own, image.has_alpha())
        }
    };
    let mut decoder_context = hayro_jpeg2000::DecoderContext::default();
    let bitmap = image.decode(&mut decoder_context).ok()?.data_u8().ok()?;
    drop(decoder_context);

    let kept = usize::from(colour);
    let mut alpha = None;
    let mut data = if kept == total {
        bitmap
    } else {
        if has_alpha {
            alpha = Some(
                bitmap
                    .chunks_exact(total)
                    .map(|sample| sample[total - 1])
                    .collect(),
            );
        }
        bitmap
            .chunks_exact(total)
            .flat_map(|sample| &sample[..kept])
            .copied()
            .collect()
    };

    // The decoder always outputs 8 bits.
    if bpc != 8 {
        data = scale(&data, bpc, colour, width, height)?;
    }

    Some(ImageData {
        data,
        alpha,
        color_space: Some(ImageColorSpace::of(colour)),
        bits_per_component: bpc,
        width,
        height,
        damaged: headers.cut,
    })
}

fn scale(
    data: &[u8],
    bit_per_component: u8,
    num_components: u8,
    width: u32,
    height: u32,
) -> Option<Vec<u8>> {
    if bit_per_component == 0 || bit_per_component > 32 {
        return None;
    }

    let div_factor = ((1 << 8) - 1) as f32;
    let mul_factor = bit_mask(bit_per_component) as f32;

    let bits_per_row = (width as usize)
        .checked_mul(num_components as usize)?
        .checked_mul(bit_per_component as usize)?;
    let input_len = bits_per_row.div_ceil(8).checked_mul(height as usize)?;
    let mut input = vec![0; input_len];
    let mut writer = BitWriter::new(&mut input, bit_per_component)?;
    let components_per_row = (num_components as usize).checked_mul(width as usize)?;

    for bytes in data.chunks_exact(components_per_row) {
        for byte in bytes {
            let scaled = ((*byte as f32 / div_factor) * mul_factor + 0.5) as u32;
            writer.write(scaled)?;
        }

        writer.align();
    }

    let final_len = writer.cur_pos() / 8;
    input.truncate(final_len);

    Some(input)
}

#[cfg(test)]
mod tests {
    use super::{decode, frame, sparsely};
    use crate::hayro::syntax::object::stream::ImageDecodeParams;
    use crate::jp2::headers;
    use alloc::vec::Vec;
    use core::sync::atomic::{AtomicU32, Ordering};

    /// The headers of a codestream of 64 by 64 with `count` components.
    fn codestream(count: u16) -> Vec<u8> {
        let mut out = alloc::vec![0xFF, 0x4F, 0xFF, 0x51];
        out.extend((38 + 3 * count).to_be_bytes());
        out.extend([0, 0]);
        for value in [64_u32, 64, 0, 0, 64, 64, 0, 0] {
            out.extend(value.to_be_bytes());
        }
        out.extend(count.to_be_bytes());
        for _ in 0..count {
            out.extend([7, 1, 1]);
        }
        // COD with no decomposition, QCD with no quantization, SOT and SOD.
        out.extend([0xFF, 0x52, 0, 12, 0, 0, 0, 1, 0, 0, 4, 4, 0, 1]);
        out.extend([0xFF, 0x5C, 0, 4, 0x40, 0x40]);
        out.extend([0xFF, 0x90, 0, 10, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0x93]);
        out
    }

    fn asking(count: u8) -> ImageDecodeParams {
        ImageDecodeParams {
            num_components: Some(count),
            ..Default::default()
        }
    }

    #[test]
    fn the_decoder_asks_whether_to_stop_at_one_check_in_many() {
        let asked = AtomicU32::new(0);
        let check = sparsely(|| asked.fetch_add(1, Ordering::Relaxed) >= 2);
        // Asked at checks 0 and 64, then no again until check 128.
        for _ in 0..128 {
            assert!(!check());
        }
        assert_eq!(asked.load(Ordering::Relaxed), 2);
        // A yes is then given at every check.
        assert!(check() && check());
        assert_eq!(asked.load(Ordering::Relaxed), 4);
    }

    /// A JP2 file whose colour box says e-sYCC (24), which the decoder refuses.
    #[test]
    fn an_esycc_picture_is_decoded() {
        let boxed = |kind: &[u8], body: &[u8]| {
            let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
            out.extend(kind);
            out.extend(body);
            out
        };
        let header = boxed(b"ihdr", &[0, 0, 0, 64, 0, 0, 0, 64, 0, 3, 7, 7, 0, 0]);
        let colour = boxed(b"colr", &[1, 0, 0, 0, 0, 0, 24]);
        let mut data = boxed(b"jP  ", &[0x0D, 0x0A, 0x87, 0x0A]);
        data.extend(boxed(b"ftyp", b"jp2 \0\0\0\0jp2 "));
        data.extend(boxed(b"jp2h", &[header, colour].concat()));
        data.extend(boxed(b"jp2c", &codestream(3)));
        let image = decode(&data, &headers(&data), &ImageDecodeParams::default()).unwrap();
        assert_eq!(image.data.len(), 64 * 64 * 3);
        // All components are at the middle value, so YCC gives a grey.
        assert_eq!(image.data[..3], [128, 128, 128]);
    }

    #[test]
    fn the_frame_counts_the_components_stored() {
        for (stored, asked) in [(1, 1), (5, 1), (200, 3)] {
            let data = codestream(stored);
            let frame = frame(&data, &headers(&data), &asking(asked));
            assert_eq!(frame, Some((64, 64, stored)));
        }
    }

    #[test]
    fn the_channels_are_those_asked_for_or_a_space_of_the_file() {
        for (stored, asked, given, alpha) in [
            (1, 1, 1, false),
            (1, 3, 1, false),
            (2, 1, 1, true),
            (2, 2, 2, false),
            (3, 1, 3, false),
            (4, 3, 3, true),
            (4, 4, 4, false),
            (5, 1, 1, false),
            (5, 3, 3, false),
            (5, 5, 5, false),
        ] {
            let data = codestream(stored);
            let image = decode(&data, &headers(&data), &asking(asked)).unwrap();
            let what = (stored, asked);
            assert_eq!(image.data.len(), 64 * 64 * given, "{what:?}");
            assert_eq!(image.alpha.is_some(), alpha, "{what:?}");
        }
    }
}
