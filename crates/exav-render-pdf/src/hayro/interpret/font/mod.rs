//! Interacting with the different kinds of PDF fonts.

use crate::hayro::cmap::{BfString, WritingMode};
use crate::hayro::interpret::context::Context;
use crate::hayro::interpret::context::InterpreterCache;
use crate::hayro::interpret::device::Device;
use crate::hayro::interpret::interpret::state::State;
use crate::hayro::interpret::util::hash128;
use crate::hayro::interpret::{CacheKey, InterpreterSettings, Paint};
use crate::hayro::syntax::object::ObjectIdentifier;
use crate::hayro::syntax::page::Resources;
use crate::hayro::syntax::xref::XRef;
use kurbo::{Affine, Rect};
use std::ops::Deref;

mod type3;

pub(crate) use crate::hayro::font::{CharCode, Font, FontCache, FontGlyph, UNITS_PER_EM};
pub use crate::hayro::font::{
    FallbackFontQuery, FontData, FontQuery, FontStretch, GlyphId, GlyphIdentifier, OutlineFontData,
    OutlineGlyph, StandardFont,
};

/// A glyph that can be drawn.
pub enum Glyph<'a> {
    /// A glyph defined by an outline.
    Outline(OutlineGlyph),
    /// A type3 glyph, defined by PDF drawing instructions.
    Type3(Box<Type3Glyph<'a>>),
}

impl Glyph<'_> {
    /// Return the Unicode text of the glyph, if it can be determined.
    pub fn as_unicode(&self) -> Option<BfString> {
        match self {
            Glyph::Outline(g) => g.as_unicode(),
            Glyph::Type3(g) => g.as_unicode(),
        }
    }

    /// Return the character code (not the CID) that selected this glyph.
    pub fn char_code(&self) -> u32 {
        match self {
            Glyph::Outline(g) => g.char_code(),
            Glyph::Type3(g) => g.char_code(),
        }
    }
}

/// A glyph and its position within a [`GlyphRun`].
pub struct PositionedGlyph<'a> {
    pub(crate) glyph: Glyph<'a>,
    pub(crate) transform: Affine,
    pub(crate) advance: f32,
}

impl PositionedGlyph<'_> {
    /// Return the transform that places this glyph in text space.
    pub fn transform(&self) -> Affine {
        self.transform
    }

    /// The width the font gives the glyph's code, without character or word
    /// spacing, in the units [`Self::transform`] maps from: the glyph ends at
    /// `(advance, 0)`, or at `(0, advance)` in vertical writing.
    pub fn advance(&self) -> f32 {
        self.advance
    }
}

impl<'a> Deref for PositionedGlyph<'a> {
    type Target = Glyph<'a>;

    fn deref(&self) -> &Self::Target {
        &self.glyph
    }
}

/// A fully materialized run of positioned glyphs.
pub struct GlyphRun<'run, 'a> {
    pub(crate) glyphs: &'run [PositionedGlyph<'a>],
    pub(crate) writing_mode: WritingMode,
}

impl<'run, 'a> GlyphRun<'run, 'a> {
    /// Return the glyphs in the run.
    pub fn glyphs(&self) -> &'run [PositionedGlyph<'a>] {
        self.glyphs
    }

    /// Return the writing mode of the font the run was shown with.
    pub fn writing_mode(&self) -> WritingMode {
        self.writing_mode
    }
}

/// A type3 glyph.
#[derive(Clone)]
pub struct Type3Glyph<'a> {
    pub(crate) glyph: crate::hayro::font::Type3Glyph<'a>,
    pub(crate) state: State<'a>,
    pub(crate) stroke_paint: Paint<'a>,
    pub(crate) in_uncolored: bool,
    pub(crate) in_shape_glyph: bool,
    pub(crate) active_streams: Vec<ObjectIdentifier>,
    pub(crate) bbox: Rect,
    pub(crate) parent_resources: Resources<'a>,
    pub(crate) cache: InterpreterCache<'a>,
    pub(crate) xref: &'a XRef<'a>,
    pub(crate) settings: InterpreterSettings,
    pub(crate) nesting_depth: u32,
}

impl<'a> Type3Glyph<'a> {
    /// Draw the type3 glyph to the given device.
    pub fn interpret(
        &self,
        device: &mut dyn Device<'a>,
        transform: Affine,
        glyph_transform: Affine,
        paint: &Paint<'a>,
    ) {
        type3::render_glyph(self, transform, glyph_transform, paint, device);
    }

    /// Return the Unicode text of the glyph, if it can be determined.
    pub fn as_unicode(&self) -> Option<BfString> {
        self.glyph.as_unicode()
    }

    /// Get the original character code that selected this glyph.
    pub fn char_code(&self) -> u32 {
        self.glyph.char_code()
    }

    /// Return the advance width of the glyph.
    pub fn advance_width(&self) -> Option<f32> {
        Some(self.glyph.advance_width())
    }
}

impl CacheKey for Type3Glyph<'_> {
    fn cache_key(&self) -> u128 {
        hash128(&(
            self.glyph.cache_key(),
            self.bbox.cache_key(),
            self.stroke_paint.cache_key(),
            self.in_uncolored,
            self.in_shape_glyph,
        ))
    }
}

impl CacheKey for GlyphIdentifier {
    fn cache_key(&self) -> u128 {
        self.glyph_key()
    }
}

pub(crate) fn get_glyph<'a>(
    font: &Font<'a>,
    glyph: GlyphId,
    char_code: CharCode,
    ctx: &mut Context<'a>,
    resources: &Resources<'a>,
) -> Glyph<'a> {
    match font.glyph(glyph, char_code) {
        FontGlyph::Outline(outline) => Glyph::Outline(outline),
        FontGlyph::Type3(glyph) => {
            let nesting_depth = ctx.nesting_depth().saturating_add(1);

            Glyph::Type3(Box::new(Type3Glyph {
                stroke_paint: ctx.get_paint(true),
                in_uncolored: ctx.is_uncolored,
                in_shape_glyph: ctx.shape_paints.is_some(),
                active_streams: ctx.active_streams.clone(),
                glyph,
                state: ctx.snapshot(),
                bbox: ctx.bbox(),
                parent_resources: resources.clone(),
                cache: ctx.interpreter_cache.clone(),
                xref: ctx.xref,
                settings: ctx.settings.clone(),
                nesting_depth,
            }))
        }
    }
}
