// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::pptx_render::ImageEffect;

/// Applies bitmap effects to straight RGBA pixels.
pub fn apply_image_effects(data: &mut [u8], effects: &[ImageEffect]) {
    for effect in effects {
        let (pixels, _) = data.as_chunks_mut::<4>();
        match effect {
            ImageEffect::BiLevel { threshold } => {
                let threshold = f64::from(threshold.clamp(0.0, 1.0)) * 255.0;
                for pixel in pixels {
                    let value = if luma(pixel) < threshold { 0 } else { 255 };
                    pixel[..3].fill(value);
                }
            }
            ImageEffect::Alpha { amount } => {
                let amount = f64::from(amount.clamp(0.0, 1.0));
                for pixel in pixels {
                    pixel[3] = (f64::from(pixel[3]) * amount).round() as u8;
                }
            }
            ImageEffect::Grayscale => {
                for pixel in pixels {
                    let value = luma(pixel).round() as u8;
                    pixel[..3].fill(value);
                }
            }
            ImageEffect::Luminance {
                brightness,
                contrast,
            } => {
                let map = luminance_map(f64::from(*brightness), f64::from(*contrast));
                for pixel in pixels {
                    for channel in &mut pixel[..3] {
                        *channel = map[usize::from(*channel)];
                    }
                }
            }
            ImageEffect::Duotone { shadow, highlight } => {
                let (Some(shadow), Some(highlight)) = (rgba(shadow), rgba(highlight)) else {
                    continue;
                };
                for pixel in pixels {
                    let ratio = luma(pixel) / 255.0;
                    for channel in 0..3 {
                        pixel[channel] = (f64::from(shadow[channel]) * (1.0 - ratio)
                            + f64::from(highlight[channel]) * ratio)
                            .round() as u8;
                    }
                    // An endpoint may be translucent. It modulates the source's own alpha
                    // rather than replacing it, or a transparent pixel would turn opaque.
                    let endpoint =
                        f64::from(shadow[3]) * (1.0 - ratio) + f64::from(highlight[3]) * ratio;
                    pixel[3] = (f64::from(pixel[3]) * endpoint / 255.0).round() as u8;
                }
            }
            ImageEffect::ColorChange {
                from,
                to,
                use_alpha,
            } => {
                let (Some(from), Some(to)) = (rgba(from), rgba(to)) else {
                    continue;
                };
                for pixel in pixels {
                    if pixel[..3] == from[..3] && (!use_alpha || pixel[3] == from[3]) {
                        pixel[..3].copy_from_slice(&to[..3]);
                        if *use_alpha {
                            pixel[3] = to[3];
                        }
                    }
                }
            }
        }
    }
}

/// `a:lum` as a 256-entry ramp, fitted black box to another renderer for the
/// same brightness and contrast.
fn luminance_map(brightness: f64, contrast: f64) -> [u8; 256] {
    let contrast = contrast.clamp(-1.0, 1.0);
    let slope = if contrast >= 0.0 {
        128.0 / (128.0 - 127.0 * contrast)
    } else {
        (128.0 + 127.0 * contrast) / 128.0
    };
    let offset = 128.0 - 128.0 * slope + 255.0 * brightness.clamp(-1.0, 1.0) * (1.0 + slope) / 2.0;
    std::array::from_fn(|value| (slope * value as f64 + offset).round().clamp(0.0, 255.0) as u8)
}

fn luma(pixel: &[u8; 4]) -> f64 {
    0.299 * f64::from(pixel[0]) + 0.587 * f64::from(pixel[1]) + 0.114 * f64::from(pixel[2])
}

fn rgba(value: &str) -> Option<[u8; 4]> {
    let hex = value.strip_prefix('#').unwrap_or(value);
    let expanded;
    let hex = match hex.len() {
        3 | 4 => {
            expanded = hex.chars().flat_map(|c| [c, c]).collect::<String>();
            expanded.as_str()
        }
        6 | 8 => hex,
        _ => return None,
    };
    let byte = |i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok();
    Some([
        byte(0)?,
        byte(2)?,
        byte(4)?,
        if hex.len() == 8 { byte(6)? } else { 255 },
    ])
}

