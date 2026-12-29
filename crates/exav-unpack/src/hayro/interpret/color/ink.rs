//! Colours as inks, for a page composited in cyan, magenta, yellow, black and
//! its spot inks, three at a time.
//!
//! An ink surface holds the additive values (1 - tint) of three inks where an
//! RGB one holds red, green and blue (ISO 32000-2 11.3.5), so a colour space
//! wrapped for a pass converts to those three and everything that paints
//! through a colour space follows.

use super::{ColorSpace, ColorSpaceType, ICCProfile, ToRgb};
use crate::hayro::smallvec::{SmallVec, smallvec};
use rustc_hash::FxHashMap;
use std::sync::{Arc, LazyLock, Mutex};

/// No ink: a channel of a pass with nothing to hold.
pub const NO_INK: u8 = u8::MAX;
/// The first spot ink. Those before are cyan, magenta, yellow and black.
pub const FIRST_SPOT: u8 = 4;
/// The black ink, after cyan, magenta and yellow.
const BLACK_INK: u8 = 3;
/// The process inks, as a mask.
pub const PROCESS_INKS: u64 = 0b1111;
/// An ink is a bit of a `u64`; a colorant past it is painted in its alternate
/// space.
const MAX_SPOTS: usize = 64 - FIRST_SPOT as usize;
/// The distinct pixels of a picture whose conversion is kept.
const MAX_CACHED: usize = 1 << 18;

/// A spot ink of the page.
#[derive(Clone, Debug)]
pub struct Spot {
    /// The colorant's name.
    pub name: Vec<u8>,
    /// What it looks like alone on paper at each tint.
    pub appearance: Arc<[[u8; 3]; 256]>,
}

/// What the first reading of a page finds out about its inks.
#[derive(Debug, Default)]
pub struct InkSurvey {
    /// The spot inks, in the order met.
    pub spots: Vec<Spot>,
    /// The inks painted by the operations overprint applies to, as masks, each
    /// once.
    pub overprinted: Vec<u64>,
    /// Something is painted in a colour that is not in inks: RGB, CalRGB, Lab,
    /// CMYK of another profile than DeviceCMYK's, or a picture that names no
    /// space.
    pub mixed: bool,
}

/// What a paint does to the inks. A set of inks is a mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Marks {
    /// In a pass: the backdrop keeps the inks of this pass.
    pub keep: bool,
    /// In a survey: the inks it may put something of.
    pub under: u64,
    /// In a survey: the inks an overprinting paint names, all the others being
    /// kept. All of them for one that does not overprint.
    pub named: u64,
}

impl Default for Marks {
    fn default() -> Self {
        Self {
            keep: false,
            under: u64::MAX,
            named: u64::MAX,
        }
    }
}

/// The inks one reading of a page converts to.
#[derive(Debug)]
pub struct InkPass {
    /// Those held in red, green and blue.
    pub inks: [u8; 3],
    /// The names of the spot inks, the first being [`FIRST_SPOT`].
    pub spots: Vec<Vec<u8>>,
    /// The content of a luminosity soft mask in CMYK: each channel is the
    /// luminosity of the colour, (0.3 (1 - C) + 0.59 (1 - M) + 0.11 (1 - Y))
    /// (1 - K) (11.5.3).
    pub mask: bool,
}

impl InkPass {
    pub(crate) fn mask() -> Arc<Self> {
        Arc::new(Self {
            inks: [NO_INK; 3],
            spots: Vec::new(),
            mask: true,
        })
    }
}

/// How an interpreter converts colours.
#[derive(Clone, Debug, Default)]
pub enum InkMode {
    /// To RGB.
    #[default]
    Off,
    /// To RGB, noting what an ink drawing would take.
    Survey(Arc<Mutex<InkSurvey>>),
    /// To the three inks of a pass.
    Pass(Arc<InkPass>),
    /// To RGB, for a search of the drawn page: `keep` says that a paint leaves
    /// some ink under it in place, which the search draws as darkening.
    Search,
}

impl InkMode {
    /// The colour space to paint `values` of `space` in, and what it does to
    /// the inks (ISO 32000-2 11.7.4.3). Values are those set as the current
    /// colour, which is where the overprint mode applies.
    pub(crate) fn paint(
        &self,
        space: ColorSpace,
        values: Option<&[f32]>,
        overprint: bool,
        mode: u8,
    ) -> (ColorSpace, Marks) {
        let keep = |keep| Marks {
            keep,
            ..Marks::default()
        };
        match self {
            Self::Off => (space, keep(false)),
            Self::Search => {
                let kept = overprint
                    && (matches!(
                        space.0.as_ref(),
                        ColorSpaceType::Separation(_) | ColorSpaceType::DeviceN(_)
                    ) || space.painted(values, mode, &mut Names::Listed(&[])) != PROCESS_INKS);
                (space, keep(kept))
            }
            Self::Survey(survey) => {
                let mut survey = survey.lock().unwrap_or_else(|e| e.into_inner());
                survey.mixed |= !space.in_inks(0);
                let found = space.painted(values, mode, &mut Names::Register(&mut survey));
                if overprint && !survey.overprinted.contains(&found) {
                    survey.overprinted.push(found);
                }
                let marks = Marks {
                    keep: false,
                    under: space.under(values, found, 0),
                    named: if overprint { found } else { u64::MAX },
                };
                (space, marks)
            }
            Self::Pass(pass) => {
                let kept = overprint && {
                    let found = space.painted(values, mode, &mut Names::Listed(&pass.spots));
                    pass.inks
                        .iter()
                        .find(|&&ink| ink != NO_INK)
                        .is_some_and(|&ink| found & (1 << ink) == 0)
                };
                (space.inked(pass.clone()), keep(kept))
            }
        }
    }
}

/// Where the number of a spot ink comes from.
enum Names<'a> {
    Register(&'a mut InkSurvey),
    Listed(&'a [Vec<u8>]),
}

impl Names<'_> {
    fn ink(
        &mut self,
        name: &[u8],
        appearance: impl FnOnce() -> Option<Box<[[u8; 3]; 256]>>,
    ) -> Option<u8> {
        let at = match self {
            Self::Register(survey) => match survey.spots.iter().position(|s| s.name == name) {
                Some(at) => at,
                None if survey.spots.len() < MAX_SPOTS => {
                    survey.spots.push(Spot {
                        name: name.to_vec(),
                        appearance: appearance()?.into(),
                    });
                    survey.spots.len() - 1
                }
                None => return None,
            },
            Self::Listed(names) => names.iter().position(|n| n == name)?,
        };
        Some(FIRST_SPOT + at as u8)
    }
}

/// Whether four values of an ICC space are inks as they are: black alone,
/// or those of the profile DeviceCMYK is shown with. Others go through their
/// profile to the colour they stand for.
fn taken_as_inks(icc: &ICCProfile, values: &[f32]) -> bool {
    icc.number_components() == 4
        && (icc.is_device_cmyk() || values.iter().take(3).all(|v| *v <= 0.0))
}

/// The process inks of which `values` has something.
fn nonzero(values: &[f32]) -> u64 {
    values
        .iter()
        .take(4)
        .enumerate()
        .filter(|(_, v)| **v > 0.0)
        .fold(0, |mask, (ink, _)| mask | 1 << ink)
}

/// The inks a value paints and their tints.
struct Tints {
    process: [f32; 4],
    spots: SmallVec<[(u8, f32); 2]>,
    /// The inks named, painted or not.
    painted: u64,
}

impl Tints {
    fn new() -> Self {
        Self {
            process: [0.0; 4],
            spots: SmallVec::new(),
            painted: 0,
        }
    }

    fn get(&self, ink: u8) -> f32 {
        match ink {
            0..FIRST_SPOT => self.process[usize::from(ink)],
            _ => self
                .spots
                .iter()
                .find(|(at, _)| *at == ink)
                .map_or(0.0, |&(_, tint)| tint),
        }
    }

    fn process(&mut self, cmyk: [f32; 4]) {
        self.process = cmyk;
        self.painted |= PROCESS_INKS;
    }
}

/// The plane of a process colorant.
pub(super) fn process_plane(name: &[u8]) -> Option<u8> {
    match name {
        b"Cyan" => Some(0),
        b"Magenta" => Some(1),
        b"Yellow" => Some(2),
        b"Black" => Some(3),
        _ => None,
    }
}

impl ColorSpace {
    /// This space converting to the inks of `pass` in place of RGB.
    pub(crate) fn inked(self, pass: Arc<InkPass>) -> Self {
        match self.0.as_ref() {
            ColorSpaceType::Inked(_) => self,
            _ => Self(Arc::new(ColorSpaceType::Inked(Inked {
                source: self,
                pass,
            }))),
        }
    }

    /// The inks `values` may put something of, `named` being those of the
    /// space. White in any space puts nothing, which only the caller sees.
    fn under(&self, values: Option<&[f32]>, named: u64, depth: u8) -> u64 {
        let Some(given) = values else {
            return named;
        };
        if depth >= 8 {
            return named;
        }
        match self.0.as_ref() {
            ColorSpaceType::DeviceCmyk(_) => nonzero(given),
            ColorSpaceType::ICCBased(icc) if taken_as_inks(icc, given) => nonzero(given),
            // 10.4.2: gray is black ink.
            ColorSpaceType::DeviceGray(_) | ColorSpaceType::CalGray(_) => 1 << 3,
            ColorSpaceType::Indexed(indexed) => {
                let at = given.first().map_or(0.0, |v| v + 0.5) as u8;
                let (base, entry) = indexed.entry(at);
                base.under(Some(&entry), named, depth + 1)
            }
            ColorSpaceType::Separation(_) if given.iter().all(|v| *v <= 0.0) => 0,
            _ => named,
        }
    }

    /// Whether colours of this space are inks: DeviceCMYK, gray, an ICC space
    /// of one component or with the profile DeviceCMYK is shown with, a spot
    /// or process colorant.
    fn in_inks(&self, depth: u8) -> bool {
        if depth >= 8 {
            return true;
        }
        match self.0.as_ref() {
            ColorSpaceType::DeviceCmyk(_)
            | ColorSpaceType::DeviceGray(_)
            | ColorSpaceType::CalGray(_)
            | ColorSpaceType::Separation(_) => true,
            ColorSpaceType::ICCBased(icc) => icc.number_components() == 1 || icc.is_device_cmyk(),
            ColorSpaceType::Inked(inked) => inked.source.in_inks(depth + 1),
            ColorSpaceType::Pattern(pattern) => pattern.color_space().in_inks(depth + 1),
            ColorSpaceType::Indexed(indexed) => indexed.entry(0).0.in_inks(depth + 1),
            ColorSpaceType::DeviceN(device_n) if device_n.ink_unknown() => device_n
                .alternate(&[])
                .is_none_or(|(space, _)| space.in_inks(depth + 1)),
            ColorSpaceType::DeviceN(_) => true,
            ColorSpaceType::DeviceRgb(_) | ColorSpaceType::CalRgb(_) | ColorSpaceType::Lab(_) => {
                false
            }
        }
    }

    /// The inks `values` paint, as a mask; with no values, those of a picture
    /// or shading in this space.
    fn painted(&self, values: Option<&[f32]>, mode: u8, names: &mut Names<'_>) -> u64 {
        // The overprint mode: a DeviceCMYK component of zero paints nothing.
        if mode == 1
            && matches!(self.0.as_ref(), ColorSpaceType::DeviceCmyk(_))
            && let Some(values) = values
        {
            return nonzero(values);
        }
        self.colorants(names, 0)
    }

    /// The inks this space names, as a mask: those it paints, whatever the
    /// values. No colour is converted.
    fn colorants(&self, names: &mut Names<'_>, depth: u8) -> u64 {
        if depth >= 8 {
            return PROCESS_INKS;
        }
        let bit = |ink: u8| 1u64 << ink;
        match self.0.as_ref() {
            ColorSpaceType::Inked(inked) => inked.source.colorants(names, depth + 1),
            ColorSpaceType::Pattern(pattern) => pattern.color_space().colorants(names, depth + 1),
            ColorSpaceType::Indexed(indexed) => indexed.entry(0).0.colorants(names, depth + 1),
            ColorSpaceType::Separation(separation) => match separation.name() {
                b"None" => 0,
                b"All" => u64::MAX,
                name => process_plane(name)
                    .or_else(|| names.ink(name, || separation.appearance()))
                    .map_or_else(
                        || {
                            separation
                                .alternate(0.0)
                                .map_or(PROCESS_INKS, |(space, _)| {
                                    space.colorants(names, depth + 1)
                                })
                        },
                        bit,
                    ),
            },
            ColorSpaceType::DeviceN(device_n) if device_n.ink_unknown() => device_n
                .alternate(&[])
                .map_or(PROCESS_INKS, |(space, _)| space.colorants(names, depth + 1)),
            ColorSpaceType::DeviceN(device_n) => {
                let mut found = 0;
                for (at, name) in device_n.names().iter().enumerate() {
                    if name == b"None" {
                        continue;
                    }
                    let ink = device_n
                        .process_plane(name)
                        .or_else(|| names.ink(name, || device_n.appearance(at)));
                    let Some(ink) = ink else {
                        return device_n
                            .alternate(&[])
                            .map_or(PROCESS_INKS, |(space, _)| space.colorants(names, depth + 1));
                    };
                    found |= bit(ink);
                }
                found
            }
            _ => PROCESS_INKS,
        }
    }

    fn tints(&self, values: &[f32], names: &mut Names<'_>, into: &mut Tints, depth: u8) {
        let value = |at: usize| values.get(at).copied().unwrap_or(0.0).clamp(0.0, 1.0);
        let cmyk = || [value(0), value(1), value(2), value(3)];
        if depth >= 8 {
            return;
        }
        match self.0.as_ref() {
            ColorSpaceType::DeviceCmyk(_) => into.process(cmyk()),
            ColorSpaceType::ICCBased(icc) if taken_as_inks(icc, values) => into.process(cmyk()),
            // 10.4.2: gray is black ink.
            ColorSpaceType::DeviceGray(_) => into.process([0.0, 0.0, 0.0, 1.0 - value(0)]),
            ColorSpaceType::Inked(inked) => inked.source.tints(values, names, into, depth + 1),
            ColorSpaceType::Pattern(pattern) => {
                pattern.color_space().tints(values, names, into, depth + 1);
            }
            ColorSpaceType::Indexed(indexed) => {
                let at = values.first().map_or(0.0, |v| v + 0.5) as u8;
                let (base, entry) = indexed.entry(at);
                base.tints(&entry, names, into, depth + 1);
            }
            ColorSpaceType::Separation(separation) => {
                let tint = value(0);
                match separation.name() {
                    b"None" => {}
                    // A screen has the process colorants only: a spot
                    // plane also tinted would add its colour to theirs.
                    b"All" => {
                        into.process([tint; 4]);
                        into.painted = u64::MAX;
                    }
                    name => {
                        let ink = process_plane(name)
                            .or_else(|| names.ink(name, || separation.appearance()));
                        match ink {
                            Some(ink) => {
                                if ink < FIRST_SPOT {
                                    into.process[usize::from(ink)] = tint;
                                } else {
                                    into.spots.push((ink, tint));
                                }
                                into.painted |= 1 << ink;
                            }
                            None => {
                                if let Some((space, values)) = separation.alternate(tint) {
                                    space.tints(&values, names, into, depth + 1);
                                }
                            }
                        }
                    }
                }
            }
            ColorSpaceType::DeviceN(device_n) if device_n.ink_unknown() => {
                if let Some((space, values)) = device_n.alternate(values) {
                    space.tints(&values, names, into, depth + 1);
                }
            }
            ColorSpaceType::DeviceN(device_n) => {
                let mut found = Tints::new();
                for (at, name) in device_n.names().iter().enumerate() {
                    let ink = match name.as_slice() {
                        b"None" => continue,
                        name => device_n
                            .process_plane(name)
                            .or_else(|| names.ink(name, || device_n.appearance(at))),
                    };
                    let Some(ink) = ink else {
                        // Past the inks that can be held: all of it in the
                        // alternate space.
                        if let Some((space, values)) = device_n.alternate(values) {
                            space.tints(&values, names, into, depth + 1);
                        }
                        return;
                    };
                    if ink < FIRST_SPOT {
                        found.process[usize::from(ink)] = value(at);
                    } else {
                        found.spots.push((ink, value(at)));
                    }
                    found.painted |= 1 << ink;
                }
                *into = found;
            }
            _ => {
                let rgba = self.to_rgba(values, 1.0).to_rgba8();
                if self.num_components() == 1 {
                    into.process([0.0, 0.0, 0.0, 1.0 - f32::from(rgba[0]) / 255.0]);
                } else {
                    let [c, m, y, k] = cmyk_of([rgba[0], rgba[1], rgba[2]]);
                    into.process([c, m, y, k].map(|v| f32::from(v) / 255.0));
                }
            }
        }
    }
}

/// A colour space converting to inks.
#[derive(Debug, Clone)]
pub(crate) struct Inked {
    pub(super) source: ColorSpace,
    pass: Arc<InkPass>,
}

impl Inked {
    /// The three channels of `values`, and whether anything is painted.
    pub(super) fn channels(&self, values: &[f32]) -> ([u8; 3], bool) {
        let mut tints = Tints::new();
        let mut names = Names::Listed(&self.pass.spots);
        self.source.tints(values, &mut names, &mut tints, 0);
        let channel = |ink: u8| match ink {
            NO_INK => 255,
            ink => 255 - (tints.get(ink) * 255.0 + 0.5) as u8,
        };
        let channels = if self.pass.mask {
            let of = |ink: u8| 1.0 - tints.get(ink);
            let luminosity = (0.3 * of(0) + 0.59 * of(1) + 0.11 * of(2)) * of(3);
            [(luminosity * 255.0 + 0.5) as u8; 3]
        } else {
            self.pass.inks.map(channel)
        };
        (channels, tints.painted != 0)
    }
}

impl ToRgb for Inked {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let count = usize::from(self.source.num_components()).max(1);
        // An index is its own byte.
        let ranges: SmallVec<[(f32, f32); 4]> = if self.source.indexed_hival().is_some() {
            smallvec![(0.0, 255.0)]
        } else {
            self.source.encoding_ranges()
        };
        let convert = |pixel: &[u8]| {
            let values: SmallVec<[f32; 8]> = pixel
                .iter()
                .zip(&ranges)
                .map(|(&byte, &(low, high))| low + f32::from(byte) / 255.0 * (high - low))
                .collect();
            self.channels(&values).0
        };
        // The bytes of DeviceCMYK are its tints, and that of DeviceGray is 1
        // less the black ink's: nothing to look up.
        let out = output.as_chunks_mut::<3>().0;
        match self.source.0.as_ref() {
            ColorSpaceType::DeviceCmyk(_) if !self.pass.mask => {
                for (pixel, out) in input.as_chunks::<4>().0.iter().zip(out) {
                    *out = self
                        .pass
                        .inks
                        .map(|ink| pixel.get(usize::from(ink)).map_or(255, |&tint| 255 - tint));
                }
                return Some(());
            }
            ColorSpaceType::DeviceGray(_) if !self.pass.mask => {
                for (&grey, out) in input.iter().zip(out) {
                    *out = self
                        .pass
                        .inks
                        .map(|ink| if ink == BLACK_INK { grey } else { 255 });
                }
                return Some(());
            }
            _ => {}
        }
        let mut seen: FxHashMap<&[u8], [u8; 3]> = FxHashMap::default();
        let mut last: Option<(&[u8], [u8; 3])> = None;
        for (pixel, out) in input.chunks_exact(count).zip(output.as_chunks_mut::<3>().0) {
            let colour = match last {
                Some((before, colour)) if before == pixel => colour,
                _ => match seen.get(pixel) {
                    Some(&colour) => colour,
                    None => {
                        let colour = convert(pixel);
                        if seen.len() < MAX_CACHED {
                            seen.insert(pixel, colour);
                        }
                        colour
                    }
                },
            };
            last = Some((pixel, colour));
            *out = colour;
        }
        Some(())
    }
}

/// The nodes a side of the table from RGB to CMYK.
const NODES: usize = 17;

/// Converts four bytes of CMYK a pixel to three of the colour they show as.
/// `false`: the profile refused.
pub fn cmyk_to_rgb(cmyk: &[u8], rgb: &mut [u8]) -> bool {
    ColorSpace::device_cmyk().convert(cmyk, rgb).is_some()
}

/// The CMYK whose colour under the profile DeviceCMYK is shown with is nearest
/// to `rgb`, read from a table made once.
fn cmyk_of([r, g, b]: [u8; 3]) -> [u8; 4] {
    static TABLE: LazyLock<Vec<[f32; 4]>> = LazyLock::new(invert_profile);
    let split = |v: u8| {
        let scaled = f32::from(v) / 255.0 * (NODES - 1) as f32;
        let low = (scaled as usize).min(NODES - 2);
        (low, scaled - low as f32)
    };
    let (r, g, b) = (split(r), split(g), split(b));
    let mut out = [0.0; 4];
    for corner in 0..8 {
        let pick = |(low, part): (usize, f32), high: bool| {
            if high {
                (low + 1, part)
            } else {
                (low, 1.0 - part)
            }
        };
        let (x, wx) = pick(r, corner & 4 != 0);
        let (y, wy) = pick(g, corner & 2 != 0);
        let (z, wz) = pick(b, corner & 1 != 0);
        let node = TABLE[(x * NODES + y) * NODES + z];
        for (out, value) in out.iter_mut().zip(node) {
            *out += wx * wy * wz * value;
        }
    }
    out.map(|v| (v * 255.0 + 0.5) as u8)
}

/// Solves each node of the table by Newton's method, with more black where
/// cyan, magenta and yellow alone do not reach.
fn invert_profile() -> Vec<[f32; 4]> {
    let targets: Vec<[f32; 3]> = (0..NODES * NODES * NODES)
        .map(|i| {
            [i / (NODES * NODES), i / NODES % NODES, i % NODES]
                .map(|v| v as f32 / (NODES - 1) as f32)
        })
        .collect();
    let mut found: Vec<[f32; 4]> = targets
        .iter()
        .map(|&[r, g, b]| {
            let grey = 1.0 - r.max(g).max(b);
            let k = ((grey - 0.25) / 0.75).max(0.0);
            let over = |v: f32| (1.0 - v - k).max(0.0) / (1.0 - k).max(0.01);
            [over(r), over(g), over(b), k]
        })
        .collect();
    let device = ColorSpace::device_cmyk();
    // The colour of each node, and of it with a little more of each of cyan,
    // magenta and yellow.
    const STEP: f32 = 16.0 / 255.0;
    let byte = |v: f32| (v.clamp(0.0, 1.0) * 255.0 + 0.5) as u8;
    let mut inks = Vec::with_capacity(found.len() * 16);
    let mut colours = vec![0; found.len() * 12];
    for round in 0..24 {
        inks.clear();
        for cmyk in &found {
            for changed in 0..4 {
                let mut tried = *cmyk;
                if changed < 3 {
                    // Downwards where there is no room above.
                    tried[changed] += if tried[changed] > 1.0 - STEP {
                        -STEP
                    } else {
                        STEP
                    };
                }
                inks.extend(tried.map(byte));
            }
        }
        if device.convert(&inks, &mut colours).is_none() {
            break;
        }
        for ((cmyk, target), seen) in found
            .iter_mut()
            .zip(&targets)
            .zip(colours.as_chunks::<12>().0)
        {
            let at = |sample: usize, channel: usize| f32::from(seen[sample * 3 + channel]) / 255.0;
            let now = [at(3, 0), at(3, 1), at(3, 2)];
            let miss = [0, 1, 2].map(|i| target[i] - now[i]);
            // What each channel changes by for a unit of each ink.
            let slope = [0, 1, 2].map(|channel| {
                [0, 1, 2].map(|ink| {
                    let step = if cmyk[ink] > 1.0 - STEP { -STEP } else { STEP };
                    (at(ink, channel) - now[channel]) / step
                })
            });
            if let Some(change) = solve(slope, miss) {
                for (value, change) in cmyk.iter_mut().zip(change) {
                    *value = (*value + change.clamp(-0.2, 0.2) * 0.7).clamp(0.0, 1.0);
                }
            }
            // Still too light with the inks near full: more black.
            let light: f32 = miss.iter().sum();
            if round % 4 == 3 && light < -0.06 && cmyk[..3].iter().any(|&v| v > 0.95) {
                cmyk[3] = (cmyk[3] + 0.08).min(1.0);
            }
        }
    }
    // Paper and nothing else for white.
    if let Some(white) = found.last_mut() {
        *white = [0.0; 4];
    }
    found
}

/// `x` with `a x = b`, by Cramer's rule.
fn solve(a: [[f32; 3]; 3], b: [f32; 3]) -> Option<[f32; 3]> {
    let det = |m: [[f32; 3]; 3]| {
        m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
            - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
            + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0])
    };
    let whole = det(a);
    (whole.abs() > 1e-4).then(|| {
        [0, 1, 2].map(|column| {
            let mut swapped = a;
            for (row, value) in swapped.iter_mut().zip(b) {
                row[column] = value;
            }
            det(swapped) / whole
        })
    })
}
