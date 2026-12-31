use super::{ToLuma, ToRgb, lab};
use moxcms::{
    ColorProfile, DataColorSpace, InPlaceTransformExecutor, Layout, RenderingIntent,
    Transform8BitExecutor, TransformOptions,
};
use std::fmt::{Debug, Formatter};
use std::sync::{Arc, OnceLock};

struct ICCColorRepr {
    number_components: usize,
    /// The values of each component: `/Range`, else those of the data space.
    ranges: Vec<(f32, f32)>,
    is_srgb: bool,
    is_lab: bool,
    is_device_cmyk: bool,
    src_profile: Option<ColorProfile>,
    src_layout: Layout,
    intent: RenderingIntent,
    transform_u8: OnceLock<Option<Arc<Transform8BitExecutor>>>,
    transform_in_place_u8: Option<Arc<dyn InPlaceTransformExecutor<u8> + Send + Sync>>,
    transform_in_place_luma_u8: Option<Arc<dyn InPlaceTransformExecutor<u8> + Send + Sync>>,
    /// The profile for each intent but perceptual, made when first asked for.
    by_intent: [OnceLock<Option<ICCProfile>>; 3],
}

/// Whether a profile has a table of its own for some intent but perceptual.
fn has_intents(profile: &ColorProfile) -> bool {
    profile.lut_a_to_b_perceptual.is_some()
        && (profile.lut_a_to_b_colorimetric.is_some() || profile.lut_a_to_b_saturation.is_some())
}

#[derive(Clone)]
pub(crate) struct ICCProfile(Arc<ICCColorRepr>);

impl Debug for ICCProfile {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "ICCColor {{..}}")
    }
}

impl ICCProfile {
    pub(super) fn new(profile: &[u8], number_components: usize) -> Option<Self> {
        let src_profile = exav_unpack::icc::parse(profile)?;
        let is_device_cmyk = profile == super::DEVICE_CMYK_PROFILE;

        const SRGB_MARKER: &[u8] = b"sRGB";

        let is_srgb = profile
            .get(52..56)
            .map(|device_model| device_model == SRGB_MARKER)
            .unwrap_or(false);
        let mut made = Self::new_from_src_profile(src_profile, is_srgb, number_components)?;
        if let Some(repr) = Arc::get_mut(&mut made.0) {
            repr.is_device_cmyk = is_device_cmyk;
        }
        Some(made)
    }

    /// Whether this is the profile DeviceCMYK is shown with.
    pub(super) fn is_device_cmyk(&self) -> bool {
        self.0.is_device_cmyk
    }

    pub(super) fn new_from_src_profile(
        src_profile: ColorProfile,
        is_srgb: bool,
        number_components: usize,
    ) -> Option<Self> {
        Self::build(
            src_profile,
            is_srgb,
            number_components,
            TransformOptions::default(),
        )
    }

    fn build(
        src_profile: ColorProfile,
        is_srgb: bool,
        number_components: usize,
        options: TransformOptions,
    ) -> Option<Self> {
        let is_lab = src_profile.color_space == DataColorSpace::Lab;
        // The transform would take the fourth component for an alpha.
        if number_components == 4
            && matches!(
                src_profile.color_space,
                DataColorSpace::Rgb | DataColorSpace::Gray | DataColorSpace::Lab
            )
        {
            return None;
        }
        let src_layout = match number_components {
            1 => Layout::Gray,
            3 => Layout::Rgb,
            4 => Layout::Rgba,
            _ => {
                return None;
            }
        };

        let dest_profile = ColorProfile::new_srgb();
        let transform_in_place_luma_u8 = if src_layout == Layout::Gray {
            let mut dest_luma_profile = ColorProfile::new_gray_with_gamma(1.0);
            dest_luma_profile.gray_trc = dest_profile.red_trc.clone();
            src_profile
                .create_in_place_transform_8bit(src_layout, &dest_luma_profile, options)
                .ok()
        } else {
            None
        };
        let transform_in_place_u8 = if src_layout == Layout::Rgb {
            src_profile
                .create_in_place_transform_8bit(src_layout, &dest_profile, options)
                .ok()
        } else {
            None
        };
        let (src_profile, transform_u8) = if transform_in_place_u8.is_some() {
            (Some(src_profile), OnceLock::new())
        } else {
            let transform_u8 = src_profile
                .create_transform_8bit(src_layout, &dest_profile, Layout::Rgb, options)
                .ok()?;
            let kept = has_intents(&src_profile).then_some(src_profile);
            (kept, OnceLock::from(Some(transform_u8)))
        };

        let ranges = if is_lab && number_components == 3 {
            lab::ENCODING.to_vec()
        } else {
            vec![(0.0, 1.0); number_components]
        };

        Some(Self(Arc::new(ICCColorRepr {
            number_components,
            ranges,
            is_srgb,
            is_lab,
            is_device_cmyk: false,
            src_profile,
            src_layout,
            intent: options.rendering_intent,
            transform_u8,
            transform_in_place_u8,
            transform_in_place_luma_u8,
            by_intent: Default::default(),
        })))
    }

    /// The profile as converted under `intent`: itself when its tables do not
    /// depend on the intent.
    pub(super) fn with_intent(&self, intent: RenderingIntent) -> Self {
        let slot = match intent {
            RenderingIntent::Perceptual => return self.clone(),
            RenderingIntent::RelativeColorimetric => 0,
            RenderingIntent::Saturation => 1,
            RenderingIntent::AbsoluteColorimetric => 2,
        };
        let Some(source) = self.0.src_profile.as_ref().filter(|p| has_intents(p)) else {
            return self.clone();
        };
        self.0.by_intent[slot]
            .get_or_init(|| {
                let options = TransformOptions {
                    rendering_intent: intent,
                    ..TransformOptions::default()
                };
                let n = self.0.number_components;
                Self::build(source.clone(), self.0.is_srgb, n, options)
                    .map(|made| made.with_ranges(&self.0.ranges))
            })
            .clone()
            .unwrap_or_else(|| self.clone())
    }

    fn with_ranges(mut self, ranges: &[(f32, f32)]) -> Self {
        if let Some(repr) = Arc::get_mut(&mut self.0) {
            repr.ranges = ranges.to_vec();
        }
        self
    }

    /// Takes the `/Range` of the stream's dictionary for a Lab profile, if it
    /// gives a range to each component. Only before the profile is shared.
    /// Other profiles read 0 to 1: with the `/Range` of every number some
    /// writers give, their 0 would be read as the middle.
    pub(super) fn with_range(mut self, values: impl Iterator<Item = f32>) -> Self {
        if !self.is_lab() {
            return self;
        }
        let values: Vec<f32> = values.take(2 * self.number_components()).collect();
        let (pairs, _) = values.as_chunks::<2>();
        if pairs.len() == self.number_components()
            && pairs
                .iter()
                .all(|[min, max]| (max - min).is_normal() && min < max)
            && let Some(repr) = Arc::get_mut(&mut self.0)
        {
            repr.ranges = pairs.iter().map(|&[min, max]| (min, max)).collect();
        }
        self
    }

    pub(super) fn ranges(&self) -> &[(f32, f32)] {
        &self.0.ranges
    }

    pub(super) fn number_components(&self) -> usize {
        self.0.number_components
    }

    pub(super) fn is_srgb(&self) -> bool {
        self.0.is_srgb
    }

    pub(super) fn is_lab(&self) -> bool {
        self.0.is_lab
    }

    fn transform_u8(&self) -> Option<&Arc<Transform8BitExecutor>> {
        self.0
            .transform_u8
            .get_or_init(|| {
                self.0
                    .src_profile
                    .as_ref()?
                    .create_transform_8bit(
                        self.0.src_layout,
                        &ColorProfile::new_srgb(),
                        Layout::Rgb,
                        TransformOptions {
                            rendering_intent: self.0.intent,
                            ..TransformOptions::default()
                        },
                    )
                    .ok()
            })
            .as_ref()
    }

    fn transform_in_place_u8(
        &self,
    ) -> Option<&Arc<dyn InPlaceTransformExecutor<u8> + Send + Sync>> {
        self.0.transform_in_place_u8.as_ref()
    }
}

/// Gives each pixel the colour made for its run: `converted` has one RGB
/// triple for each run of equal pixels.
fn spread_runs(pixels: &[[u8; 4]], converted: &[u8], output: &mut [u8]) {
    let mut runs = converted.as_chunks::<3>().0.iter();
    let mut colour = [0; 3];
    let mut last = None;
    for (pixel, to) in pixels.iter().zip(output.as_chunks_mut::<3>().0) {
        if last != Some(pixel) {
            last = Some(pixel);
            colour = runs.next().copied().unwrap_or(colour);
        }
        *to = colour;
    }
}

impl ToRgb for ICCProfile {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let transform = self.transform_u8()?;
        let (pixels, rest) = input.as_chunks::<4>();
        // A CMYK conversion costs far more than a comparison, and flat areas
        // repeat a colour: each run is converted once.
        if self.number_components() == 4
            && rest.is_empty()
            && pixels.len() > 1
            && output.len() == pixels.len() * 3
        {
            let mut distinct = pixels.to_vec();
            distinct.dedup();
            let mut converted = alloc::vec![0; distinct.len() * 3];
            transform
                .transform(distinct.as_flattened(), &mut converted)
                .ok()?;
            spread_runs(pixels, &converted, output);
        } else {
            transform.transform(input, output).ok()?;
        }

        Some(())
    }

    fn convert_in_place(&self, input: &mut [u8]) -> Option<()> {
        if !self.is_srgb() {
            self.transform_in_place_u8()?.transform(input).ok()?;
        }

        Some(())
    }
}

impl ToLuma for ICCProfile {
    fn to_luma(&self, input: &mut [u8]) -> Option<()> {
        if self.number_components() != 1 {
            return None;
        }

        self.0
            .transform_in_place_luma_u8
            .as_ref()?
            .transform(input)
            .ok()?;

        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ICCProfile, ToRgb};
    use moxcms::ColorProfile;

    #[test]
    fn a_profile_of_three_components_does_not_read_four() {
        let profile = ColorProfile::new_srgb().encode().unwrap();
        assert!(ICCProfile::new(&profile, 3).is_some());
        assert!(ICCProfile::new(&profile, 4).is_none());
    }

    #[test]
    fn runs_of_a_cmyk_colour_convert_as_each_pixel_alone() {
        let profile =
            ICCProfile::new(include_bytes!("../assets/CGATS001Compat-v2-micro.icc"), 4).unwrap();
        let (a, b, c) = ([0, 0, 0, 0], [200, 10, 90, 4], [3, 250, 0, 128]);
        let pixels = [a, a, b, a, a, c, c, c, b];
        let mut together = [0; 27];
        profile
            .convert(pixels.as_flattened(), &mut together)
            .unwrap();
        for (pixel, together) in pixels.iter().zip(together.as_chunks::<3>().0) {
            let mut alone = [0; 3];
            profile.convert(pixel, &mut alone).unwrap();
            assert_eq!(*together, alone, "{pixel:?}");
        }
    }
}
