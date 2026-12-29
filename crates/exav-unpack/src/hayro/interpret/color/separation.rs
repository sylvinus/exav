use super::{ColorSpace, ToRgb, U8Lookup, u8_to_f32};
use crate::hayro::interpret::cache::Cache;
use crate::hayro::interpret::function::{Function, MAX_COMPONENTS};
use crate::hayro::syntax::object::{Array, Name, Object};

#[derive(Debug, Clone)]
pub(crate) struct Separation {
    alternate_space: ColorSpace,
    tint_transform: Function,
    is_none_separation: bool,
    name: Vec<u8>,
    lookup: U8Lookup<[u8; 3]>,
}

impl Separation {
    pub(super) fn new(array: &Array<'_>, cache: &Cache, depth: u8) -> Option<Self> {
        let mut iter = array.flex_iter();
        let _ = iter.next::<Name<'_>>()?;
        let name = iter.next::<Name<'_>>()?;
        let alternate_space = ColorSpace::new_nested(iter.next::<Object<'_>>()?, cache, depth)?;
        let tint_transform = Function::new(&iter.next::<Object<'_>>()?)?;
        // `All` is deliberately not special-cased, matching other viewers.
        let is_none_separation = name.as_str() == "None";

        Some(Self {
            alternate_space,
            tint_transform,
            is_none_separation,
            name: name.as_ref().to_vec(),
            lookup: U8Lookup::default(),
        })
    }

    pub(super) fn name(&self) -> &[u8] {
        &self.name
    }

    /// What the colorant looks like alone at each of 256 tints.
    pub(super) fn appearance(&self) -> Option<Box<[[u8; 3]; 256]>> {
        let mut table = Box::new([[0; 3]; 256]);
        for (i, colour) in table.iter_mut().enumerate() {
            *colour = self.color(i as f32 / 255.0)?;
        }
        Some(table)
    }

    /// `tint` in the alternate space.
    pub(super) fn alternate(&self, tint: f32) -> Option<(&ColorSpace, Vec<f32>)> {
        let mut values = vec![0.0; self.tint_transform.num_outputs()];
        self.tint_transform.eval(&[tint], &mut values)?;
        Some((&self.alternate_space, values))
    }

    fn convert_inner(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let mut values = [0.0; MAX_COMPONENTS];
        let values = &mut values[..self.tint_transform.num_outputs()];
        let mut evaluated = Vec::with_capacity(input.len() * values.len());

        for n in input {
            if self.tint_transform.eval(&[u8_to_f32(*n)], values).is_some() {
                evaluated.extend(self.alternate_space.encode_values(values));
            } else {
                evaluated.extend(
                    self.alternate_space
                        .encode_values(&self.alternate_space.initial_color()),
                );
            }
        }

        self.alternate_space.convert(&evaluated, output)
    }

    /// The colour of one tint, without the rounding to 256 steps that pictures
    /// are converted with: a transform may turn on the exact value.
    pub(super) fn color(&self, tint: f32) -> Option<[u8; 3]> {
        let mut values = [0.0; MAX_COMPONENTS];
        let values = &mut values[..self.tint_transform.num_outputs()];
        self.tint_transform.eval(&[tint.clamp(0.0, 1.0)], values)?;
        let mut output = [0; 3];
        self.alternate_space.convert_values(values, &mut output)?;
        Some(output)
    }

    fn u8_lookup(&self) -> Option<&[[u8; 3]; 256]> {
        self.lookup
            .get_or_init(|input, output| self.convert_inner(input, output))
    }
}

impl ToRgb for Separation {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        let lookup = self.u8_lookup()?;
        for (input, output) in input.iter().zip(output.as_chunks_mut::<3>().0) {
            output.copy_from_slice(&lookup[*input as usize]);
        }

        Some(())
    }

    fn is_none(&self) -> bool {
        self.is_none_separation
    }
}
