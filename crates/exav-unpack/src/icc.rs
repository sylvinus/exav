//! ICC colour profiles (ICC.1): the one reader, and the conversion of samples
//! to sRGB with them.
//!
//! moxcms reads every tag a profile's table lists, and its reader of text tags
//! is not bounded by the size of the profile. [`parse`] hands it a table of the
//! tags a conversion to sRGB reads, each once (ICC.1 7.3.1 allows a signature
//! once).

use std::borrow::Cow;

use moxcms::{
    ColorProfile, DataColorSpace, Layout, ParsingOptions, TransformExecutor, TransformOptions,
};

/// The bytes of the header, ahead of the tag table.
const HEADER: usize = 128;
/// The bytes of one entry of the tag table.
const ENTRY: usize = 12;

/// The tags that say how device values relate to the connection space.
const READ: [&[u8; 4]; 15] = [
    b"rXYZ", b"gXYZ", b"bXYZ", b"rTRC", b"gTRC", b"bTRC", b"kTRC", b"wtpt", b"bkpt", b"lumi",
    b"cicp", b"chad", b"A2B0", b"A2B1", b"A2B2",
];

/// `profile` with a tag table of [`READ`] alone.
fn colour_tags(profile: &[u8]) -> Option<Cow<'_, [u8]>> {
    let count = u32::from_be_bytes(*profile.get(HEADER..)?.first_chunk()?);
    let table = profile
        .get(HEADER + 4..)?
        .get(..(count as usize).checked_mul(ENTRY)?)?;
    let mut seen = [false; READ.len()];
    let kept: Vec<&[u8; ENTRY]> = table
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .filter(|entry| {
            READ.iter()
                .position(|tag| entry.starts_with(*tag))
                .is_some_and(|i| !std::mem::replace(&mut seen[i], true))
        })
        .collect();
    if kept.len() == count as usize {
        return Some(Cow::Borrowed(profile));
    }
    // The table only shrinks, so the offsets to the tags' data stay as they are.
    let mut out = profile.to_vec();
    out[HEADER..HEADER + 4].copy_from_slice(&(kept.len() as u32).to_be_bytes());
    for (to, entry) in out[HEADER + 4..]
        .as_chunks_mut::<ENTRY>()
        .0
        .iter_mut()
        .zip(&kept)
    {
        *to = **entry;
    }
    Some(Cow::Owned(out))
}

/// A profile's colour tags. `None` when it is damaged, or larger than moxcms
/// reads.
pub(crate) fn parse(profile: &[u8]) -> Option<ColorProfile> {
    if profile.len() >= ParsingOptions::default().max_profile_size {
        return None;
    }
    ColorProfile::new_from_slice(&colour_tags(profile)?).ok()
}

/// What a profile's device values are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space {
    Gray,
    Rgb,
    Cmyk,
    Lab,
}

impl Space {
    /// The components of a colour.
    pub fn channels(self) -> usize {
        match self {
            Space::Gray => 1,
            Space::Rgb | Space::Lab => 3,
            Space::Cmyk => 4,
        }
    }

    /// The components of a colour once converted: grey stays grey.
    pub fn converted(self) -> usize {
        match self {
            Space::Gray => 1,
            _ => 3,
        }
    }

    fn layouts(self) -> (Layout, Layout) {
        match self {
            Space::Gray => (Layout::Gray, Layout::Gray),
            Space::Rgb | Space::Lab => (Layout::Rgb, Layout::Rgb),
            // moxcms takes four components by the name of an RGBA layout.
            Space::Cmyk => (Layout::Rgba, Layout::Rgb),
        }
    }
}

/// The conversion from a profile to sRGB.
pub struct ToSrgb {
    source: ColorProfile,
    space: Space,
}

impl ToSrgb {
    /// `None` when the profile is damaged, is of another space than grey, RGB,
    /// CMYK or Lab, cannot be converted from, or changes no colour.
    pub fn new(profile: &[u8]) -> Option<ToSrgb> {
        std::panic::catch_unwind(|| Self::of(parse(profile)?)).ok()?
    }

    /// From Adobe RGB (1998), which a file may name without carrying a profile.
    pub fn adobe_rgb() -> Option<ToSrgb> {
        Self::of(ColorProfile::new_adobe_rgb())
    }

    fn of(source: ColorProfile) -> Option<ToSrgb> {
        let space = match source.color_space {
            DataColorSpace::Gray => Space::Gray,
            DataColorSpace::Rgb => Space::Rgb,
            DataColorSpace::Cmyk => Space::Cmyk,
            DataColorSpace::Lab => Space::Lab,
            _ => return None,
        };
        let to = ToSrgb { source, space };
        (!to.is_identity()?).then_some(to)
    }

    pub fn space(&self) -> Space {
        self.space
    }

    fn destination(&self) -> ColorProfile {
        let srgb = ColorProfile::new_srgb();
        if self.space != Space::Gray {
            return srgb;
        }
        let mut grey = ColorProfile::new_gray_with_gamma(1.0);
        grey.gray_trc = srgb.red_trc;
        grey
    }

    /// Whether a sample of colours comes out as it went in, within one level:
    /// an sRGB profile, however it is written. `None` when there is no
    /// conversion.
    fn is_identity(&self) -> Option<bool> {
        const LEVELS: [u8; 6] = [0, 16, 48, 128, 208, 255];
        let samples: Vec<u8> = match self.space {
            Space::Gray => LEVELS.to_vec(),
            Space::Rgb => LEVELS
                .iter()
                .flat_map(|&r| {
                    LEVELS
                        .iter()
                        .flat_map(move |&g| LEVELS.iter().flat_map(move |&b| [r, g, b]))
                })
                .collect(),
            _ => vec![0; self.space.channels()],
        };
        let converted = self.convert8(&samples, self.space.channels())?;
        Some(
            matches!(self.space, Space::Gray | Space::Rgb)
                && converted
                    .iter()
                    .zip(&samples)
                    .all(|(a, b)| a.abs_diff(*b) <= 1),
        )
    }

    /// Converts pixels of `per_pixel` samples, the colour first; what follows
    /// it (alpha) is kept. `None` when `per_pixel` cannot hold the colour.
    pub fn convert8(&self, samples: &[u8], per_pixel: usize) -> Option<Vec<u8>> {
        let (from, to) = self.space.layouts();
        let transform = self
            .source
            .create_transform_8bit(from, &self.destination(), to, TransformOptions::default())
            .ok()?;
        self.run(&*transform, samples, per_pixel)
    }

    /// [`ToSrgb::convert8`] for 16-bit samples.
    pub fn convert16(&self, samples: &[u16], per_pixel: usize) -> Option<Vec<u16>> {
        let (from, to) = self.space.layouts();
        let transform = self
            .source
            .create_transform_16bit(from, &self.destination(), to, TransformOptions::default())
            .ok()?;
        self.run(&*transform, samples, per_pixel)
    }

    fn run<T: Copy + Default>(
        &self,
        transform: &(dyn TransformExecutor<T> + Send + Sync),
        samples: &[T],
        per_pixel: usize,
    ) -> Option<Vec<T>> {
        /// Pixels converted at a time.
        const BLOCK: usize = 4096;
        let (from, to) = (self.space.channels(), self.space.converted());
        let extra = per_pixel.checked_sub(from)?;
        if !samples.len().is_multiple_of(per_pixel) {
            return None;
        }
        let mut out = Vec::with_capacity(samples.len() / per_pixel * (to + extra));
        let (mut colour, mut converted) = (Vec::new(), Vec::new());
        for block in samples.chunks(BLOCK * per_pixel) {
            colour.clear();
            for pixel in block.chunks_exact(per_pixel) {
                colour.extend_from_slice(&pixel[..from]);
            }
            converted.resize(block.len() / per_pixel * to, T::default());
            transform.transform(&colour, &mut converted).ok()?;
            for (pixel, new) in block
                .chunks_exact(per_pixel)
                .zip(converted.chunks_exact(to))
            {
                out.extend_from_slice(new);
                out.extend_from_slice(&pixel[from..]);
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Display P3 profile with its tag table given each tag `times` over.
    fn repeated(times: usize) -> Vec<u8> {
        let profile = ColorProfile::new_display_p3().encode().unwrap();
        let count = u32::from_be_bytes(*profile[HEADER..].first_chunk().unwrap()) as usize;
        let table = &profile[HEADER + 4..][..count * ENTRY];
        let grown = count * times * ENTRY;
        let mut out = profile[..HEADER].to_vec();
        out.extend(((count * times) as u32).to_be_bytes());
        let by = (grown - table.len()) as u32;
        for _ in 0..times {
            for entry in table.as_chunks::<ENTRY>().0 {
                out.extend_from_slice(&entry[..4]);
                let offset = u32::from_be_bytes(entry[4..8].try_into().unwrap());
                out.extend((offset + by).to_be_bytes());
                out.extend_from_slice(&entry[8..]);
            }
        }
        out.extend_from_slice(&profile[HEADER + 4 + table.len()..]);
        out
    }

    #[test]
    fn a_tag_is_read_once() {
        let table = repeated(3);
        let kept = colour_tags(&table).unwrap();
        let count = u32::from_be_bytes(*kept[HEADER..].first_chunk().unwrap()) as usize;
        let tags: Vec<&[u8]> = kept[HEADER + 4..][..count * ENTRY]
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .map(|e| &e[..4])
            .collect();
        let mut unique = tags.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(tags.len(), unique.len(), "{tags:?}");
        assert!(tags.iter().all(|t| READ.iter().any(|r| *t == r.as_slice())));
        assert!(parse(&table).is_some());
    }

    #[test]
    fn a_profile_converts_and_srgb_does_not() {
        let srgb = ColorProfile::new_srgb().encode().unwrap();
        assert!(ToSrgb::new(&srgb).is_none());
        let p3 = ColorProfile::new_display_p3().encode().unwrap();
        let p3 = ToSrgb::new(&p3).expect("Display P3 differs from sRGB");
        // A P3 green is outside sRGB; alpha is kept.
        let out = p3.convert8(&[100, 200, 100, 7], 4).unwrap();
        assert!(out[0] < 90 && out[1] > 200 && out[3] == 7, "{out:?}");
        assert!(p3.convert8(&[0, 0], 2).is_none());
    }

    #[test]
    fn a_damaged_profile_is_not_one() {
        let p3 = ColorProfile::new_display_p3().encode().unwrap();
        assert!(ToSrgb::new(&p3[..HEADER + 8]).is_none());
        let mut count = p3;
        count[HEADER..HEADER + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(ToSrgb::new(&count).is_none());
    }
}
