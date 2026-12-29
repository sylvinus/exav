use super::form::FormXObject;
use crate::hayro::interpret::color::ink::{InkMode, InkPass};
use crate::hayro::interpret::color::{Color, ColorComponents, ColorSpace};
use crate::hayro::interpret::context::{Context, InterpreterCache};
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::function::{Function, TransferFunction};
use crate::hayro::interpret::interpret::state::State;
use crate::hayro::interpret::util::hash128;
use crate::hayro::interpret::{CacheKey, InterpreterSettings};
use crate::hayro::smallvec::smallvec;
use crate::hayro::syntax::object::Stream;
use crate::hayro::syntax::object::dict::keys::*;
use crate::hayro::syntax::object::{Dict, Object};
use crate::hayro::syntax::object::{Name, ObjectIdentifier};
use crate::hayro::syntax::page::Resources;
use crate::hayro::syntax::xref::XRef;
use kurbo::Affine;
use std::fmt::Debug;
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::rc::Rc;

/// The type of a soft mask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskType {
    /// A luminosity mask.
    Luminosity,
    /// An alpha mask.
    Alpha,
}

struct Repr<'a> {
    dict_key: u128,
    parent_resources_key: Option<u128>,
    group: FormXObject<'a>,
    mask_type: MaskType,
    parent_resources: Resources<'a>,
    root_transform: Affine,
    bbox: kurbo::Rect,
    interpreter_cache: InterpreterCache<'a>,
    transfer_function: Option<TransferFunction>,
    settings: InterpreterSettings,
    background: Color,
    xref: &'a XRef<'a>,
    nesting_depth: u32,
    /// The streams being drawn where the mask was set, not to be entered again.
    active_streams: Vec<ObjectIdentifier>,
}

impl Hash for Repr<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.dict_key.hash(state);
        self.parent_resources_key.hash(state);
        self.root_transform.cache_key().hash(state);
        self.bbox.cache_key().hash(state);
    }
}

/// A soft mask.
#[derive(Clone, Hash)]
pub struct SoftMask<'a>(Rc<Repr<'a>>);

impl Debug for SoftMask<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SoftMask({:032x})", self.0.dict_key)
    }
}

impl PartialEq for SoftMask<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cache_key() == other.cache_key()
    }
}

impl Eq for SoftMask<'_> {}

impl CacheKey for SoftMask<'_> {
    fn cache_key(&self) -> u128 {
        hash128(self)
    }
}

impl<'a> SoftMask<'a> {
    pub(crate) fn new(
        dict: &Dict<'a>,
        context: &Context<'a>,
        parent_resources: Resources<'a>,
    ) -> Option<Self> {
        let group_stream = dict.get::<Stream<'_>>(G)?;
        let group = FormXObject::new(&group_stream, &context.settings)?;
        let transfer_function = dict
            .get::<Object<'_>>(TR)
            .and_then(|o| Function::new(&o))
            .map(TransferFunction::new);
        // Set for a luminosity mask whose group is in CMYK.
        let mut inks = InkMode::Off;
        let (mask_type, background) = match dict.get::<Name<'_>>(S)?.deref() {
            LUMINOSITY => {
                // The space only reads /BC: a group that names none keeps
                // its mask, in gray.
                let cs = group
                    .dict
                    .get::<Dict<'_>>(GROUP)
                    .and_then(|g| g.get::<Object<'_>>(CS))
                    .and_then(|o| ColorSpace::new(o, &context.interpreter_cache.object_cache))
                    .unwrap_or_else(ColorSpace::device_gray);
                let cs = if cs.num_components() == 4 {
                    let pass = InkPass::mask();
                    inks = InkMode::Pass(pass.clone());
                    cs.inked(pass)
                } else {
                    cs
                };
                let color = dict
                    .get::<ColorComponents>(BC)
                    .map(|c| Color::new(cs, c, 1.0))
                    .unwrap_or(Color::new(ColorSpace::device_gray(), smallvec![0.0], 1.0));

                (MaskType::Luminosity, color)
            }
            ALPHA => (
                MaskType::Alpha,
                // Background color attribute should only be used with luminosity masks.
                Color::new(ColorSpace::device_gray(), smallvec![0.0], 1.0),
            ),
            _ => return None,
        };
        let nesting_depth = context.nesting_depth().saturating_add(1);
        let parent_resources_key = group
            .resources
            .is_none()
            .then(|| context.interpreter_cache.key_of(&parent_resources));

        Some(Self(Rc::new(Repr {
            dict_key: dict.cache_key(),
            parent_resources_key,
            group,
            mask_type,
            root_transform: context.ctm(),
            transfer_function,
            bbox: context.bbox(),
            interpreter_cache: context.interpreter_cache.clone(),
            // A mask is computed from its group's own colours, not the page's
            // inks.
            settings: InterpreterSettings {
                inks,
                ..context.settings.clone()
            },
            xref: context.xref,
            background,
            parent_resources,
            nesting_depth,
            active_streams: context.active_streams.clone(),
        })))
    }

    /// Interpret the contents of the mask into the given device.
    pub fn interpret(&self, device: &mut dyn Device<'a>) {
        let state = State::new(self.0.root_transform);
        let mut ctx = Context::new_with(
            self.0.root_transform,
            self.0.bbox,
            &self.0.interpreter_cache,
            self.0.xref,
            self.0.settings.clone(),
            state,
            self.0.nesting_depth,
        );
        ctx.active_streams = self.0.active_streams.clone();
        self.0
            .group
            .draw(&self.0.parent_resources, &mut ctx, device);
    }

    /// Return the underlying mask type.
    pub fn mask_type(&self) -> MaskType {
        self.0.mask_type
    }

    /// The background color against which the mask should be composited.
    pub fn background_color(&self) -> Color {
        self.0.background.clone()
    }

    /// Return the transfer function that should be used for the mask.
    pub fn transfer_function(&self) -> Option<&TransferFunction> {
        self.0.transfer_function.as_ref()
    }
}
