use super::ink::process_plane;
use super::separation::Separation;
use super::{ColorSpace, ToRgb, U8Lookup, u8_to_f32};
use crate::hayro::interpret::cache::Cache;
use crate::hayro::interpret::function::{Function, MAX_COMPONENTS};
use crate::hayro::syntax::object::dict::keys::{COLORANTS, COLORSPACE, COMPONENTS, PROCESS};
use crate::hayro::syntax::object::{Array, Dict, Name, Object};
use rustc_hash::FxHashMap;

const MAX_CACHED_COLORS: usize = 1 << 18;

/// The most colorants a `/Colorants` dictionary is read for.
const MAX_COLORANTS: usize = 64;

type Attributes = (Vec<(Vec<u8>, u8)>, Vec<(Vec<u8>, Separation)>);

/// `/Process` and `/Colorants` of an attributes dictionary (ISO 32000-2
/// 8.6.6.5).
fn read_attributes(attributes: &Dict<'_>, cache: &Cache, depth: u8) -> Attributes {
    let process = attributes
        .get::<Dict<'_>>(PROCESS)
        .filter(|process| {
            process
                .get::<Object<'_>>(COLORSPACE)
                .and_then(|o| ColorSpace::new_nested(o, cache, depth + 1))
                .is_some_and(|space| space.num_components() == 4)
        })
        .and_then(|process| process.get::<Array<'_>>(COMPONENTS))
        .map(|names| {
            names
                .iter::<Name<'_>>()
                .take(4)
                .enumerate()
                .map(|(plane, name)| (name.as_ref().to_vec(), plane as u8))
                .collect()
        })
        .unwrap_or_default();
    let colorants = attributes
        .get::<Dict<'_>>(COLORANTS)
        .map(|colorants| {
            colorants
                .keys()
                .take(MAX_COLORANTS)
                .filter_map(|name| {
                    let array = colorants.get::<Array<'_>>(name.as_ref())?;
                    let separation = Separation::new(&array, cache, depth + 1)?;
                    Some((name.as_ref().to_vec(), separation))
                })
                .collect()
        })
        .unwrap_or_default();
    (process, colorants)
}

#[derive(Debug, Clone)]
pub(crate) struct DeviceN {
    alternate_space: ColorSpace,
    pub(super) num_components: u8,
    tint_transform: Function,
    names: Vec<Vec<u8>>,
    /// The components of an NChannel space's process colour space, by the
    /// plane each is.
    process: Vec<(Vec<u8>, u8)>,
    /// The spaces an NChannel space gives for its spot colorants.
    colorants: Vec<(Vec<u8>, Separation)>,
    lookup: U8Lookup<[u8; 3]>,
}

impl DeviceN {
    pub(super) fn new(array: &Array<'_>, cache: &Cache, depth: u8) -> Option<Self> {
        let mut iter = array.flex_iter();
        let _ = iter.next::<Name<'_>>()?;
        let names = iter
            .next::<Array<'_>>()?
            .iter::<Name<'_>>()
            .collect::<Vec<_>>();
        let num_components = u8::try_from(names.len()).ok()?;
        let alternate_space = ColorSpace::new_nested(iter.next::<Object<'_>>()?, cache, depth)?;
        let tint_transform = Function::new(&iter.next::<Object<'_>>()?)?;

        if num_components == 0 || num_components as usize > MAX_COMPONENTS {
            return None;
        }

        let names: Vec<Vec<u8>> = names.iter().map(|n| n.as_ref().to_vec()).collect();
        let (process, colorants) = iter
            .next::<Dict<'_>>()
            .map(|attributes| read_attributes(&attributes, cache, depth))
            .unwrap_or_default();

        Some(Self {
            alternate_space,
            num_components,
            tint_transform,
            names,
            process,
            colorants,
            lookup: U8Lookup::default(),
        })
    }

    pub(super) fn names(&self) -> &[Vec<u8>] {
        &self.names
    }

    /// Whether what a spot colorant looks like alone is not known: the tint
    /// transform of a space with `/None` colorants may take the colour from
    /// those, and `/Colorants` does not give the ink. Such a space is painted
    /// in its alternate space.
    pub(super) fn ink_unknown(&self) -> bool {
        self.names.iter().any(|name| name == b"None")
            && self.names.iter().any(|name| {
                name != b"None"
                    && self.process_plane(name).is_none()
                    && !self.colorants.iter().any(|(n, _)| n == name)
            })
    }

    /// The process plane the colorant `name` paints, if it is one.
    pub(super) fn process_plane(&self, name: &[u8]) -> Option<u8> {
        process_plane(name).or_else(|| {
            self.process
                .iter()
                .find(|(n, _)| n == name)
                .map(|&(_, plane)| plane)
        })
    }

    /// What the colorant at `at` looks like alone at each of 256 tints.
    pub(super) fn appearance(&self, at: usize) -> Option<Box<[[u8; 3]; 256]>> {
        let name = self.names.get(at)?;
        if let Some((_, separation)) = self.colorants.iter().find(|(n, _)| n == name) {
            return separation.appearance();
        }
        let mut pixels = vec![0; 256 * usize::from(self.num_components)];
        for (tint, pixel) in pixels
            .chunks_exact_mut(usize::from(self.num_components))
            .enumerate()
        {
            pixel[at] = tint as u8;
        }
        let mut table = Box::new([[0; 3]; 256]);
        self.convert_inner(&pixels, table.as_flattened_mut())?;
        Some(table)
    }

    /// `values` in the alternate space.
    pub(super) fn alternate(&self, values: &[f32]) -> Option<(&ColorSpace, Vec<f32>)> {
        let count = usize::from(self.num_components);
        let mut input = vec![0.0; count];
        for (to, from) in input.iter_mut().zip(values) {
            *to = *from;
        }
        let mut output = vec![0.0; self.tint_transform.num_outputs()];
        self.tint_transform.eval(&input, &mut output)?;
        Some((&self.alternate_space, output))
    }

    fn evaluate(&self, input: &[u8]) -> Vec<u8> {
        let num_components = self.num_components as usize;
        let num_encoded = self.alternate_space.num_components() as usize;
        let mut components = [0.0; MAX_COMPONENTS];
        let components = &mut components[..num_components];
        let mut values = [0.0; MAX_COMPONENTS];
        let values = &mut values[..self.tint_transform.num_outputs()];
        let mut evaluate_pixel = |pixel: &[u8]| {
            for (component, value) in components.iter_mut().zip(pixel) {
                *component = u8_to_f32(*value);
            }

            if self.tint_transform.eval(components, values).is_some() {
                self.alternate_space.encode_values(values)
            } else {
                self.alternate_space
                    .encode_values(&self.alternate_space.initial_color())
            }
        };
        let mut evaluated = Vec::with_capacity(input.len() / num_components * num_encoded);

        if num_components > 8 {
            for pixel in input.chunks_exact(num_components) {
                evaluated.extend(evaluate_pixel(pixel));
            }

            return evaluated;
        }

        let mut cached = Vec::new();
        let mut offsets = FxHashMap::default();
        let mut previous = None;

        for pixel in input.chunks_exact(num_components) {
            let key = pixel
                .iter()
                .fold(0_u64, |key, value| (key << 8) | u64::from(*value));

            let offset = match previous {
                Some((previous_key, offset)) if previous_key == key => Some(offset),
                _ => match offsets.get(&key) {
                    Some(&offset) => Some(offset),
                    None if offsets.len() < MAX_CACHED_COLORS => {
                        let offset = cached.len();
                        cached.extend(evaluate_pixel(pixel));
                        offsets.insert(key, offset);

                        Some(offset)
                    }
                    None => None,
                },
            };

            match offset {
                Some(offset) => {
                    evaluated.extend_from_slice(&cached[offset..offset + num_encoded]);
                    previous = Some((key, offset));
                }
                None => evaluated.extend(evaluate_pixel(pixel)),
            }
        }

        evaluated
    }

    fn convert_inner(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let evaluated = self.evaluate(input);
        self.alternate_space.convert(&evaluated, output)
    }

    fn u8_lookup(&self) -> Option<&[[u8; 3]; 256]> {
        self.lookup
            .get_or_init(|input, output| self.convert_inner(input, output))
    }
}

impl ToRgb for DeviceN {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        if self.num_components == 1 {
            let lookup = self.u8_lookup()?;
            for (input, output) in input.iter().zip(output.as_chunks_mut::<3>().0) {
                output.copy_from_slice(&lookup[*input as usize]);
            }

            Some(())
        } else {
            self.convert_inner(input, output)
        }
    }

    fn convert_in_place(&self, input: &mut [u8]) -> Option<()> {
        if self.num_components != 3 {
            return None;
        }

        let evaluated = self.evaluate(input);
        self.alternate_space.convert(&evaluated, input)
    }
}
