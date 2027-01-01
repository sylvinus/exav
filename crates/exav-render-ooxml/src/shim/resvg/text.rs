//! A `<text>` element turned into outlines: one face for each character, the
//! runs shaped by the `rustybuzz` shim, lines under and through as `usvg`
//! places them. Text is set left to right; runs of mixed direction keep their
//! logical order.

use skrifa::instance::{LocationRef, Size};
use skrifa::outline::{DrawSettings, OutlinePen};
use skrifa::{GlyphId, MetadataProvider};

use super::fonts::{Database, Wanted};
use super::guard::{self, Reason};
use super::parse::Error;
use super::rustybuzz::{self, UnicodeBuffer};
use super::tiny_skia::{self, PathBuilder, Rect};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Anchor {
    Start,
    Middle,
    End,
}

pub(super) struct Request<'a> {
    pub(super) text: &'a str,
    pub(super) families: &'a [String],
    pub(super) size: f32,
    pub(super) wanted: Wanted,
    pub(super) anchor: Anchor,
    pub(super) x: &'a [f32],
    pub(super) y: &'a [f32],
    pub(super) underline: bool,
    pub(super) line_through: bool,
}

/// The outlines of one text, in its own coordinates.
pub(super) struct Outlines {
    pub(super) under: PathBuilder,
    pub(super) glyphs: PathBuilder,
    pub(super) over: PathBuilder,
}

/// Whether `c` is of a script written from right to left.
fn right_to_left(c: char) -> bool {
    matches!(c, '\u{590}'..='\u{8ff}' | '\u{fb1d}'..='\u{fdff}' | '\u{fe70}'..='\u{feff}'
        | '\u{10800}'..='\u{10fff}' | '\u{1e800}'..='\u{1efff}')
}

/// What the texts of one picture have made.
#[derive(Default)]
pub(super) struct Shaper {
    /// Path pieces made so far, for the bound on them.
    pieces: usize,
}

struct Pen<'a> {
    path: &'a mut PathBuilder,
    x: f32,
    y: f32,
    scale: f32,
    pieces: usize,
}

impl Pen<'_> {
    fn at(&self, x: f32, y: f32) -> (f32, f32) {
        (self.x + x * self.scale, self.y - y * self.scale)
    }
}

impl OutlinePen for Pen<'_> {
    fn move_to(&mut self, x: f32, y: f32) {
        let (x, y) = self.at(x, y);
        self.path.move_to(x, y);
        self.pieces += 1;
    }

    fn line_to(&mut self, x: f32, y: f32) {
        let (x, y) = self.at(x, y);
        self.path.line_to(x, y);
        self.pieces += 1;
    }

    fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        let ((cx, cy), (x, y)) = (self.at(cx, cy), self.at(x, y));
        self.path.quad_to(cx, cy, x, y);
        self.pieces += 1;
    }

    fn curve_to(&mut self, ax: f32, ay: f32, bx: f32, by: f32, x: f32, y: f32) {
        let ((ax, ay), (bx, by), (x, y)) = (self.at(ax, ay), self.at(bx, by), self.at(x, y));
        self.path.cubic_to(ax, ay, bx, by, x, y);
        self.pieces += 1;
    }

    fn close(&mut self) {
        self.path.close();
        self.pieces += 1;
    }
}

/// One glyph to place: which face, its offsets and its advance, in the units
/// of the picture.
struct Glyph {
    face: usize,
    id: u32,
    dx: f32,
    dy: f32,
    advance: f32,
    /// The character at the start of its cluster.
    c: char,
}

impl Shaper {
    /// The first of the named families that has a face, or any face at all.
    fn primary(db: &Database, families: &[String], wanted: Wanted) -> Option<usize> {
        families
            .iter()
            .map(|f| match f.as_str() {
                "serif" => "Times New Roman",
                "sans-serif" => "Arial",
                "monospace" => "Courier New",
                other => other,
            })
            .chain(["Times New Roman"])
            .find_map(|family| db.query(family, wanted))
            .or_else(|| (!db.is_empty()).then_some(0))
    }

    fn shape(
        db: &Database,
        face: usize,
        run: &str,
        size: f32,
        out: &mut Vec<Glyph>,
    ) -> Result<(), Error> {
        let lost = Error::Unsupported("text that cannot be set");
        let made = db.face(face).shaper().ok_or(lost)?;
        let scale = size / made.units_per_em() as f32;
        let mut buffer = UnicodeBuffer::new();
        buffer.push_str(run);
        let shaped = rustybuzz::shape(made, &[], buffer);
        // The shaper gives nothing back when it fails.
        if shaped.glyph_infos().is_empty() && !run.is_empty() {
            return Err(lost);
        }
        for (info, position) in shaped.glyph_infos().iter().zip(shaped.glyph_positions()) {
            let c = run
                .get(info.cluster as usize..)
                .and_then(|rest| rest.chars().next())
                .unwrap_or(' ');
            out.push(Glyph {
                face,
                id: info.glyph_id,
                dx: position.x_offset as f32 * scale,
                dy: position.y_offset as f32 * scale,
                advance: position.x_advance as f32 * scale,
                c,
            });
        }
        Ok(())
    }

    /// The glyphs of a chunk, each character in the first face that has it.
    fn glyphs(db: &Database, primary: usize, text: &str, size: f32) -> Result<Vec<Glyph>, Error> {
        let primary_font = db.face(primary).font();
        let has = |c| {
            primary_font
                .as_ref()
                .is_some_and(|f| f.charmap().map(c).is_some())
        };
        let mut out = Vec::new();
        let (mut start, mut face) = (0, primary);
        for (at, c) in text.char_indices() {
            let next = if has(c) {
                primary
            } else {
                db.with_char(c).unwrap_or(primary)
            };
            if next != face {
                if at > start {
                    Self::shape(db, face, &text[start..at], size, &mut out)?;
                }
                (start, face) = (at, next);
            }
        }
        if start < text.len() {
            Self::shape(db, face, &text[start..], size, &mut out)?;
        }
        Ok(out)
    }

    /// Where the text goes, in the first face of the database when it holds
    /// none of the families. An error when it holds no face at all: the text
    /// would be lost.
    pub(super) fn layout(
        &mut self,
        db: &Database,
        request: &Request<'_>,
        max_pieces: usize,
    ) -> Result<Outlines, Error> {
        let mut out = Outlines {
            under: PathBuilder::new(),
            glyphs: PathBuilder::new(),
            over: PathBuilder::new(),
        };
        if request.text.trim().is_empty() {
            return Ok(out);
        }
        // Set left to right all the same, and reported.
        if request.text.chars().any(right_to_left) {
            tiny_skia::leave_out();
        }
        let primary = Self::primary(db, request.families, request.wanted)
            .ok_or(Error::Unsupported("text with no font"))?;
        let size = request.size;
        // A character with a position of its own starts a chunk, which is
        // anchored on its own.
        let mut starts: Vec<(usize, usize)> = request
            .text
            .char_indices()
            .enumerate()
            .filter(|&(i, _)| i == 0 || i < request.x.len() || i < request.y.len())
            .map(|(i, (at, _))| (i, at))
            .collect();
        starts.push((usize::MAX, request.text.len()));
        let (mut x, mut y) = (0.0, 0.0);
        for pair in starts.windows(2) {
            let [(i, from), (_, to)] = [pair[0], pair[1]];
            x = request.x.get(i).copied().unwrap_or(x);
            y = request.y.get(i).copied().unwrap_or(y);
            let glyphs = Self::glyphs(db, primary, &request.text[from..to], size)?;
            let width: f32 = glyphs.iter().map(|g| g.advance).sum();
            let left = x - match request.anchor {
                Anchor::Start => 0.0,
                Anchor::Middle => width / 2.0,
                Anchor::End => width,
            };
            let mut pen = left;
            for glyph in &glyphs {
                self.outline(db, glyph, pen + glyph.dx, y - glyph.dy, size, &mut out)?;
                pen += glyph.advance;
                if self.pieces > max_pieces {
                    guard::left_out(Reason::SvgTextSegments);
                    return Err(Error::TooLarge);
                }
            }
            self.lines(db, primary, request, (left, y, width), &mut out);
            x = left + width;
        }
        Ok(out)
    }

    fn outline(
        &mut self,
        db: &Database,
        glyph: &Glyph,
        x: f32,
        y: f32,
        size: f32,
        out: &mut Outlines,
    ) -> Result<(), Error> {
        let Some(font) = db.face(glyph.face).font() else {
            return Ok(());
        };
        let outlines = font.outline_glyphs();
        let Some(drawn) = outlines.get(GlyphId::new(glyph.id)) else {
            // A font of pictures: the text would be lost.
            return if glyph.c.is_whitespace() {
                Ok(())
            } else {
                Err(Error::Unsupported("a glyph without an outline"))
            };
        };
        let units = font
            .metrics(Size::unscaled(), LocationRef::default())
            .units_per_em;
        let mut pen = Pen {
            path: &mut out.glyphs,
            x,
            y,
            scale: size / f32::from(units),
            pieces: 0,
        };
        let settings = DrawSettings::unhinted(Size::unscaled(), LocationRef::default());
        // A broken glyph is left out, as other readers do, and reported.
        if drawn.draw(settings, &mut pen).is_err() {
            tiny_skia::leave_out();
        }
        self.pieces += pen.pieces;
        Ok(())
    }

    /// The underline and the line through of one chunk.
    fn lines(
        &self,
        db: &Database,
        face: usize,
        request: &Request<'_>,
        (left, baseline, width): (f32, f32, f32),
        out: &mut Outlines,
    ) {
        let Some(font) = db.face(face).font() else {
            return;
        };
        let metrics = font.metrics(Size::unscaled(), LocationRef::default());
        let units = f32::from(metrics.units_per_em);
        let scale = request.size / units;
        let (under, thickness) = metrics
            .underline
            .map_or((-units / 9.0, units / 12.0), |d| (d.offset, d.thickness));
        let thickness = if thickness > 0.0 {
            thickness
        } else {
            units / 12.0
        };
        let x_height = metrics
            .x_height
            .filter(|&h| h > 0.0)
            .unwrap_or((metrics.ascent - metrics.descent) * 0.45);
        let through = metrics.strikeout.map_or(x_height / 2.0, |d| d.offset);
        let line = |path: &mut PathBuilder, above: f32| {
            let middle = baseline - above * scale;
            let half = thickness * scale / 2.0;
            if let Some(rect) = Rect::from_ltrb(left, middle - half, left + width, middle + half) {
                path.push_rect(rect);
            }
        };
        if request.underline {
            line(&mut out.under, under);
        }
        if request.line_through {
            line(&mut out.over, through);
        }
    }
}
