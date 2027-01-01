//! Draws through the interpreter what is not written in the file: the content a
//! viewer makes for an annotation that has no appearance stream.

use std::collections::HashMap;

use kurbo::{Affine, BezPath};

use crate::hayro::interpret::{
    BlendMode, Context, Device, FillRule, InterpreterWarning, StopFn, TextStateFont, interpret,
};
use crate::hayro::syntax::content::TypedIter;
use crate::hayro::syntax::object::dict::keys::{OC, SUBTYPE, TYPE0};
use crate::hayro::syntax::object::{Dict, FromBytes, Name};
use crate::hayro::syntax::page::Resources;

/// Helvetica with WinAnsi codes, for text whose font the file does not give.
const HELVETICA: &[u8] =
    b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>";

/// A font not in the file whose codes are the characters: the caller's fonts
/// stand in for it. Its name is of no font, for them to go by the character.
const ANY: &[u8] = b"<< /Type /Font /Subtype /Type0 /BaseFont /Sans /Encoding /Identity-H \
/ToUnicode /Identity-H /DescendantFonts [<< /Type /Font /Subtype /CIDFontType2 /BaseFont /Sans \
/CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 600 >>] >>";

/// A character of a font: the bytes that select it and its advance in
/// thousandths of the size.
#[derive(Clone, Copy, Debug)]
pub struct Code {
    bytes: [u8; 2],
    len: u8,
    pub advance: f32,
}

impl Code {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// A font to write text in, by the characters it has.
pub struct TextFont<'a> {
    font: TextStateFont<'a>,
    /// `None` when any character is one.
    codes: Option<HashMap<char, Code>>,
}

impl<'a> TextFont<'a> {
    /// The font of a dictionary. `None` when it does not load or is a Type 3
    /// font, whose glyphs are not in the units of the others.
    pub fn load<D: Device<'a>>(dict: &Dict<'a>, canvas: &mut Canvas<'_, 'a, D>) -> Option<Self> {
        let subtype = dict.get::<Name<'_>>(SUBTYPE)?;
        if subtype.as_ref() == b"Type3" {
            return None;
        }
        let composite = subtype.as_ref() == TYPE0;
        let font = canvas.context.resolve_font(dict)?;
        if !matches!(font, TextStateFont::Font(_)) {
            return None;
        }
        let mut codes = HashMap::new();
        // The space of one and of two bytes is all there is to look at.
        let last: u32 = if composite { 0xFFFF } else { 0xFF };
        for value in 0..=last {
            let bytes = if composite {
                [(value >> 8) as u8, value as u8]
            } else {
                [value as u8, 0]
            };
            let used = if composite { 2 } else { 1 };
            let code = font.read_code(&bytes[..used], 0);
            if usize::from(code.len) != used {
                continue;
            }
            let glyph_id = font.map_code(code);
            if font.lacks(code, glyph_id) {
                continue;
            }
            let unicode = match font.glyph(glyph_id, code) {
                crate::hayro::font::FontGlyph::Outline(g) => g.as_unicode(),
                crate::hayro::font::FontGlyph::Type3(g) => g.as_unicode(),
            };
            let c = match unicode {
                Some(crate::hayro::cmap::BfString::Char(c)) => c,
                _ => continue,
            };
            let advance = font.code_advance(code).x as f32;
            codes.entry(c).or_insert(Code {
                bytes,
                len: used as u8,
                advance,
            });
        }
        Some(Self {
            font,
            codes: Some(codes),
        })
    }

    /// Helvetica, with the glyphs the reader carries.
    pub fn helvetica<D: Device<'a>>(canvas: &mut Canvas<'_, 'a, D>) -> Option<Self> {
        Self::load(&Dict::from_bytes(HELVETICA)?, canvas)
    }

    /// The caller's fonts, a character at a time, with an empty box for one no
    /// font has. The advance of a [`Code`] is not what showing it moves by: each
    /// is to be shown at a place of its own.
    pub fn any<D: Device<'a>>(canvas: &mut Canvas<'_, 'a, D>) -> Option<Self> {
        let font = canvas.context.resolve_font(&Dict::from_bytes(ANY)?)?;
        matches!(font, TextStateFont::Font(_)).then(|| Self { font, codes: None })
    }

    pub fn code(&self, c: char) -> Option<Code> {
        let Some(codes) = &self.codes else {
            let bytes = u16::try_from(u32::from(c)).ok()?.to_be_bytes();
            let code = self.font.read_code(&bytes, 0);
            return Some(Code {
                bytes,
                len: 2,
                advance: self.font.drawn_width(code),
            });
        };
        codes.get(&c).copied()
    }
}

/// How an annotation is put on the page.
#[derive(Clone, Copy, Debug)]
pub struct Paint {
    /// From the space the content is written in to the one the page is in.
    pub transform: Affine,
    pub opacity: f32,
    pub multiply: bool,
}

/// What content is drawn on.
pub struct Canvas<'c, 'a, D> {
    context: &'c mut Context<'a>,
    device: &'c mut D,
    resources: Resources<'a>,
}

impl<'a, D: Device<'a>> Canvas<'_, 'a, D> {
    pub fn device(&mut self) -> &mut D {
        self.device
    }

    /// Whether the interpreter was told to stop.
    pub fn stopped(&self) -> bool {
        self.context.settings.stop.as_ref().is_some_and(|s| s())
    }

    /// What [`Self::stopped`] asks.
    pub fn stop(&self) -> Option<StopFn> {
        self.context.settings.stop.clone()
    }

    /// Text that has no glyph is missing from the page.
    pub fn missing_font(&self) {
        (self.context.settings.warning_sink)(InterpreterWarning::UnsupportedFont);
    }

    /// Runs content stream operators, with no resources.
    pub fn ops(&mut self, content: &[u8]) {
        interpret(
            TypedIter::new(content),
            &self.resources,
            self.context,
            self.device,
        );
    }

    /// Shows the codes of `text` at `(x, y)`, `size` high, after `color`.
    pub fn text(
        &mut self,
        font: &TextFont<'a>,
        size: f32,
        color: &str,
        (x, y): (f64, f64),
        text: &[u8],
    ) {
        let mut content = format!("{color} BT {x:.3} {y:.3} Td <").into_bytes();
        for byte in text {
            content.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        content.extend_from_slice(b"> Tj ET");
        self.context.save_state();
        let state = self.context.text_state_mut();
        state.font = Some(font.font.clone());
        state.font_size = size;
        self.ops(&content);
        self.context.restore_state(self.device);
    }

    /// Runs `draw` under `transform`, and inside `clip` (in the new space).
    pub fn within(
        &mut self,
        transform: Affine,
        clip: Option<kurbo::Rect>,
        draw: impl FnOnce(&mut Self),
    ) {
        self.context.save_state();
        self.context.pre_concat_affine(transform);
        if let Some(clip) = clip {
            use kurbo::Shape;
            let path: BezPath = self.context.ctm() * clip.to_path(0.1);
            self.context
                .push_clip_path(path, FillRule::NonZero, self.device);
        }
        draw(self);
        self.context.restore_state(self.device);
    }
}

/// Draws what `draw` asks for as the appearance of `annot`: in its layer, with
/// its opacity and blend mode.
pub fn draw_appearance<'a, D: Device<'a>>(
    annot: &Dict<'a>,
    paint: Paint,
    context: &mut Context<'a>,
    device: &mut D,
    draw: impl FnOnce(&mut Canvas<'_, 'a, D>),
) {
    let in_layer = annot.get::<Dict<'_>>(OC).map(|oc| match annot.get_ref(OC) {
        Some(oc_ref) => context.ocg_state.begin_ocg(&oc, oc_ref.into()),
        None => context.ocg_state.begin_ocmd(&oc),
    });
    context.save_state();
    context.pre_concat_affine(paint.transform);
    context.push_root_transform();
    context.fill_paint_mut().alpha = paint.opacity;
    context.stroke_paint_mut().alpha = paint.opacity;
    if paint.multiply {
        context.compositing_mut().blend_mode = BlendMode::Multiply;
    }
    context.announce_layers(device);
    let resources = Resources::new(Dict::default());
    let mut canvas = Canvas {
        context,
        device,
        resources,
    };
    draw(&mut canvas);
    context.pop_root_transform();
    context.restore_state(device);
    if in_layer.is_some() {
        context.ocg_state.end_marked_content();
    }
}
