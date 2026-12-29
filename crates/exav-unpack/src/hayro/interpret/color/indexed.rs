use super::{ColorSpace, ToLuma, ToRgb, U8Lookup};
use crate::hayro::interpret::cache::Cache;
use crate::hayro::smallvec::SmallVec;
use crate::hayro::syntax::object::{Array, Name, Object};
use std::borrow::Cow;

#[derive(Debug, Clone)]
pub(crate) struct Indexed {
    values: Vec<Vec<u8>>,
    hival: u8,
    base: Box<ColorSpace>,
    lookup: U8Lookup<[u8; 3]>,
    luma_lookup: U8Lookup<u8>,
}

impl Indexed {
    pub(super) fn new(array: &Array<'_>, cache: &Cache, depth: u8) -> Option<Self> {
        let mut iter = array.flex_iter();
        let _ = iter.next::<Name<'_>>()?;
        let base_color_space = ColorSpace::new_nested(iter.next::<Object<'_>>()?, cache, depth)?;
        let hival = iter.next::<u32>()?.min(u8::MAX as u32) as u8;

        let values = {
            // Read once: a failed read of a reference still moves past it.
            let data = match iter.next::<Object<'_>>()? {
                Object::Stream(s) => s.decoded_data().ok()?,
                Object::String(s) => Cow::Owned(s.to_vec()),
                _ => return None,
            };

            let num_components = base_color_space.num_components();

            let mut byte_iter = data.iter().copied();

            // A byte spans the component's range in the base space (ISO
            // 32000-2 8.6.6.3); the conversion may read another span (Lab).
            let ranges = base_color_space.component_ranges();
            let encoding = base_color_space.encoding_ranges();

            let mut vals = vec![];
            for _ in 0..=hival {
                let mut temp = vec![];

                for component in 0..usize::from(num_components) {
                    // A table some bytes short is used as far as it goes, the
                    // rest black, as other readers do.
                    let mut byte = byte_iter.next().unwrap_or(0);
                    if let (Some(&(min, max)), Some(&(low, high))) =
                        (ranges.get(component), encoding.get(component))
                        && (min, max) != (low, high)
                    {
                        let value = min + f32::from(byte) / 255.0 * (max - min);
                        byte = ((value - low) / (high - low) * 255.0 + 0.5) as u8;
                    }
                    temp.push(byte);
                }

                vals.push(temp);
            }

            vals
        };

        Some(Self {
            values,
            hival,
            base: Box::new(base_color_space),
            lookup: U8Lookup::default(),
            luma_lookup: U8Lookup::default(),
        })
    }

    /// The same table over the base `change` gives.
    pub(super) fn with_base(&self, change: impl FnOnce(ColorSpace) -> ColorSpace) -> Self {
        Self {
            values: self.values.clone(),
            hival: self.hival,
            base: Box::new(change((*self.base).clone())),
            lookup: U8Lookup::default(),
            luma_lookup: U8Lookup::default(),
        }
    }

    /// The base space, and the entry `index` as values of it.
    pub(super) fn entry(&self, index: u8) -> (&ColorSpace, SmallVec<[f32; 4]>) {
        let bytes = &self.values[usize::from(index.min(self.hival))];
        let values = bytes
            .iter()
            .zip(self.base.encoding_ranges())
            .map(|(&byte, (low, high))| low + f32::from(byte) / 255.0 * (high - low))
            .collect();
        (&self.base, values)
    }

    pub(super) fn hival(&self) -> u8 {
        self.hival
    }

    fn convert_inner(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let mut indexed = vec![0; input.len() * self.base.num_components() as usize];

        for (input, output) in input
            .iter()
            .zip(indexed.chunks_exact_mut(self.base.num_components() as usize))
        {
            let idx = (*input).min(self.hival) as usize;
            output.copy_from_slice(&self.values[idx]);
        }

        self.base.convert(&indexed, output)
    }

    fn u8_lookup(&self) -> Option<&[[u8; 3]; 256]> {
        self.lookup
            .get_or_init(|input, output| self.convert_inner(input, output))
    }

    fn u8_luma_lookup(&self) -> Option<&[u8; 256]> {
        self.luma_lookup.get_or_init_with(|_| {
            let rgb = self.u8_lookup()?;
            if rgb
                .iter()
                .any(|pixel| pixel[0] != pixel[1] || pixel[0] != pixel[2])
            {
                return None;
            }

            Some(Box::new(core::array::from_fn(|index| rgb[index][0])))
        })
    }
}

impl ToRgb for Indexed {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let lookup = self.u8_lookup()?;
        for (input, output) in input.iter().zip(output.as_chunks_mut::<3>().0) {
            output.copy_from_slice(&lookup[*input as usize]);
        }

        Some(())
    }
}

impl ToLuma for Indexed {
    fn to_luma(&self, input: &mut [u8]) -> Option<()> {
        let lookup = self.u8_luma_lookup()?;

        for value in input {
            *value = lookup[*value as usize];
        }

        Some(())
    }
}
