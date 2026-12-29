use super::{DecodeContext, decode_u8_samples, fix_image_length, unpack_samples};
use crate::hayro::interpret::color::{ToLuma, ToRgb};
use crate::hayro::interpret::interpret::state::ActiveTransferFunction;
use crate::hayro::interpret::x_object::image::ImageXObject;
use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::object::dict::keys::*;

/// Samples made into colour: one byte a pixel (grey) or three (RGB), and the
/// coverage a colour key mask gives them.
pub(crate) struct Converted {
    pub(crate) colour: Vec<u8>,
    pub(crate) channels: usize,
    pub(crate) key: Option<Vec<u8>>,
}

/// The sample ranges that a colour key mask makes transparent.
pub(crate) fn color_key(obj: &ImageXObject<'_>) -> Option<SmallVec<[u16; 4]>> {
    obj.stream.dict().get::<SmallVec<[u16; 4]>>(MASK)
}

/// Converts the rows of samples that `ctx` holds.
pub(crate) fn convert_image(
    obj: &ImageXObject<'_>,
    mut ctx: DecodeContext<'_>,
    color_key_mask: Option<&[u16]>,
) -> Option<Converted> {
    let num_components = ctx.color_space.num_components() as usize;

    // To prevent a panic when calling the `chunks` method.
    if num_components == 0 {
        return None;
    }

    let key = match color_key_mask {
        Some(ranges) => Some(decode_color_key_mask(&ctx, ranges)?),
        None => None,
    };

    let mut components = decode_u8_samples(
        ctx.data,
        ctx.width,
        ctx.height,
        &ctx.color_space,
        ctx.bits_per_component,
        &ctx.decode_arr,
    )?;

    fix_image_length(
        &mut components,
        ctx.width,
        &mut ctx.height,
        0,
        num_components,
    )?;

    let luma = obj
        .transfer_function
        .as_ref()
        .is_none_or(|t| matches!(t, ActiveTransferFunction::Single(_)))
        && ctx.color_space.to_luma(&mut components).is_some();

    let mut colour = components;
    if !luma && ctx.color_space.convert_in_place(&mut colour).is_none() {
        let mut output = vec![0; ctx.width as usize * ctx.height as usize * 3];
        ctx.color_space.convert(&colour, &mut output)?;
        colour = output;
    }

    if let Some(transfer_function) = &obj.transfer_function {
        transfer_function.apply_to(&mut colour);
    }

    Some(Converted {
        colour,
        channels: if luma { 1 } else { 3 },
        key,
    })
}

fn decode_color_key_mask(ctx: &DecodeContext<'_>, ranges: &[u16]) -> Option<Vec<u8>> {
    let num_components = ctx.color_space.num_components() as usize;
    let components = unpack_samples(
        ctx.data,
        ctx.width,
        ctx.height,
        num_components,
        ctx.bits_per_component,
    )?;
    let mut data = Vec::with_capacity(ctx.width as usize * ctx.height as usize);

    for pixel in components.chunks_exact(num_components) {
        let mut value = 0;

        for (component, min_max) in pixel.iter().zip(ranges.as_chunks::<2>().0) {
            if *component > min_max[1] || *component < min_max[0] {
                value = 255;
            }
        }

        data.push(value);
    }

    let mut height = ctx.height;
    fix_image_length(&mut data, ctx.width, &mut height, 0, 1)?;

    Some(data)
}
