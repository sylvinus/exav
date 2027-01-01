//! Text placement records.
//!
//! An outline glyph is rasterised by the host, so for those this side stops at
//! placement: anchor point, height, rotation, slant, the alignment codes and
//! which bundled face to use. The renderer finishes the layout. A stroke glyph
//! never gets this far: it becomes geometry in the tessellator, so that the
//! drawing's lineweight decides its thickness.
//!
//! Widths come from [`super::font::Metrics`] and are measured in **cap
//! heights**, because a DWG text height is a cap height. See DESIGN.md section
//! 5.3 for why substitution is unavoidable here.

use super::font::{Face, Metrics};
use std::sync::Arc;

/// Horizontal alignment, matching the DXF codes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum HAlign {
    Left = 0,
    Center = 1,
    Right = 2,
    Aligned = 3,
    Middle = 4,
    Fit = 5,
}

/// Vertical alignment, matching the DXF codes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum VAlign {
    Baseline = 0,
    Bottom = 1,
    Middle = 2,
    Top = 3,
}

/// One laid-out line of text, in drawing coordinates.
#[derive(Clone, Debug)]
pub struct TextRun {
    pub x: f64,
    pub y: f64,
    /// One cap height of advance along the baseline, width factor applied.
    pub u: [f64; 2],
    /// One cap height up the glyphs, oblique applied. With `u`, it carries
    /// rotation, mirroring and a block's non-uniform scale.
    pub v: [f64; 2],
    pub rgba: u32,
    pub attr: u32,
    pub h_align: HAlign,
    pub v_align: VAlign,
    pub text: String,
    /// Which bundled face draws this run.
    pub face: super::font::Face,
    /// Position in the drawing's draw order.
    pub order: u32,
    /// The clip region the run is drawn through, from 1 (`Scene::clips`),
    /// or 0: a run that crosses a viewport's edge or an XCLIP boundary is
    /// cut there by the renderer, which knows how wide it is.
    pub clip: u16,
}

impl TextRun {
    /// Cap height on the sheet.
    pub fn height(&self) -> f64 {
        self.v[0].hypot(self.v[1])
    }

    /// The longer of the frame's two units, for bounding what the run covers.
    pub fn unit(&self) -> f64 {
        self.u[0].hypot(self.u[1]).max(self.height())
    }
}

/// A run's frame (`TextRun::u`, `TextRun::v`) from a height, a rotation, a
/// width factor and an oblique angle (radians, leaning right).
pub fn frame(height: f64, rotation: f64, width_factor: f64, oblique: f64) -> ([f64; 2], [f64; 2]) {
    let (s, c) = rotation.sin_cos();
    let height = if height > 0.0 { height } else { 1.0 };
    let w = if width_factor > 0.0 {
        width_factor
    } else {
        1.0
    };
    let t = if oblique.abs() < std::f64::consts::FRAC_PI_2 {
        oblique.tan()
    } else {
        0.0
    };
    (
        [c * height * w, s * height * w],
        [(c * t - s) * height, (s * t + c) * height],
    )
}

/// A TEXT's or ATTRIB's frame, mirrored as its generation flags say: 2
/// backward (mirrored along the baseline), 4 upside down. A mirror turns the
/// slant the other way too.
pub fn generated_frame(
    height: f64,
    rotation: f64,
    width_factor: f64,
    oblique: f64,
    generation: i16,
) -> ([f64; 2], [f64; 2]) {
    let backward = generation & 2 != 0;
    let upside_down = generation & 4 != 0;
    let lean = if backward != upside_down {
        -oblique
    } else {
        oblique
    };
    let (mut u, mut v) = frame(height, rotation, width_factor, lean);
    if backward {
        u = [-u[0], -u[1]];
    }
    if upside_down {
        v = [-v[0], -v[1]];
    }
    (u, v)
}

/// How far below the baseline a face's descenders reach, in cap heights:
/// where Bottom alignment puts the baseline. The outline faces' are their
/// OS/2 descenders over their cap heights; the stroke font stands in for
/// SHX fonts, whose usual one (txt.shx: 2 below 6 above) is a third.
pub fn descent(face: Face) -> f64 {
    match face {
        Face::Stroke(_) => 1.0 / 3.0,
        Face::TrueType(f) => match f.family {
            super::font::Family::Sans => 434.0 / 1409.0,
            super::font::Family::Serif => 442.0 / 1341.0,
            super::font::Family::Mono => 615.0 / 1349.0,
        },
    }
}

/// Where the baseline sits from the anchor, in cap heights up: Bottom puts
/// the descenders on it, Middle centres the capitals, Top their tops, and
/// the Middle horizontal alignment (TEXT's MIDDLE, unlike Middle Center)
/// centres capitals and descenders together.
pub fn baseline_offset(h: HAlign, v: VAlign, face: Face) -> f64 {
    if h == HAlign::Middle {
        return -(1.0 - descent(face)) / 2.0;
    }
    match v {
        VAlign::Baseline => 0.0,
        VAlign::Bottom => descent(face),
        VAlign::Middle => -0.5,
        VAlign::Top => -1.0,
    }
}

pub const TEXT_RECORD_BYTES: usize = 48;

/// MTEXT default line spacing, as a multiple of text height.
pub const MTEXT_LINE_SPACING: f64 = 1.66;

/// Slack on the box width before a line is broken.
///
/// Text is drawn with a substituted face whose strings are a few percent wider
/// or narrower than the font the drawing names, so a measured width that only
/// just exceeds the box says nothing. Breaking there is the worse mistake:
/// overflowing a box by a fraction is a blemish, while wrapping a line that
/// AutoCAD keeps whole moves everything below it.
const WRAP_SLACK: f64 = 1.1;

/// The slack where the advances are the drawing's font's own: the rounding of
/// the width tables.
const EXACT_SLACK: f64 = 1.01;

/// Where the tab after `cursor` lands: the paragraph's next stop, else the
/// next multiple of four text heights.
pub fn next_tab_stop(cursor: f64, paragraph: &Paragraph, height: f64) -> f64 {
    let unit = paragraph.unit(height);
    let at = paragraph
        .tabs
        .partition_point(|s| *s * unit <= cursor + 1e-9);
    if let Some(stop) = paragraph.tabs.get(at) {
        return *stop * unit;
    }
    let step = (height * 4.0).max(1e-9);
    ((cursor / step).floor() + 1.0) * step
}

/// What a paragraph's lines are broken against.
pub struct Setting<'a> {
    pub paragraph: &'a Paragraph,
    /// The entity's text height.
    pub height: f64,
    /// Drawing units per cap height of measured text.
    pub size: f64,
    /// The text begins the paragraph.
    pub first: bool,
}

/// Break one MTEXT paragraph to a box `width` drawing units wide.
///
/// Breaks at spaces and tabs only. A word wider than the box overflows it
/// rather than being split, which is what AutoCAD does, and is what keeps a
/// scale bar's "10m" label on one line when the substituted font is wider than
/// the drawing's own. Trailing blanks do not push a line over the edge.
pub fn wrap_line(line: &str, width: f64, f: &Metrics, setting: &Setting) -> Vec<String> {
    if !(width > 0.0) || line.is_empty() {
        return vec![line.to_string()];
    }
    let p = setting.paragraph;
    let unit = p.unit(setting.height);
    let slack = if f.exact() { EXACT_SLACK } else { WRAP_SLACK };
    let limit = width * slack - p.right * unit;
    let rest = p.indent * unit;

    let mut out: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut cursor = rest
        + if setting.first {
            p.first_indent * unit
        } else {
            0.0
        };
    // Tabs alone do not make a line to break after.
    let mut has_text = false;

    for word in split_keeping_blanks(line) {
        if word == "\t" {
            current.push('\t');
            cursor = next_tab_stop(cursor, p, setting.height);
            continue;
        }
        let w = f.measure(word) * setting.size;

        // A run of spaces never forces a break: it would only hang past the
        // edge, where AutoCAD lets it sit.
        if !word.starts_with(' ') && has_text && cursor + w > limit {
            out.push(current.trim_end_matches([' ', '\t']).to_string());
            current.clear();
            cursor = rest;
        }

        current.push_str(word);
        cursor += w;
        has_text = true;
    }

    out.push(current);
    out
}

#[cfg(test)]
thread_local!(static STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });

/// The character at `at`, in constant time. Tests count the steps it takes.
fn char_at(chars: &[char], at: usize) -> Option<char> {
    #[cfg(test)]
    STEPS.with(|n| n.set(n.get() + 1));
    chars.get(at).copied()
}

/// Break a line of styled runs to a box `width` drawing units wide, with
/// text of the entity's `height` drawn at `size` units per cap height.
///
/// The break points are decided on the line as a whole, then the runs are cut
/// to match: a colour change in the middle of a sentence must not change where
/// the sentence wraps.
pub fn wrap_spans(line: &Line, width: f64, height: f64, size: f64, f: &Metrics) -> Vec<Line> {
    let setting = Setting {
        paragraph: &line.paragraph,
        height,
        size,
        first: line.first,
    };
    let spans = &line.spans;
    let as_lines = |runs: Vec<Vec<Span>>| -> Vec<Line> {
        let count = runs.len();
        runs.into_iter()
            .enumerate()
            .map(|(i, spans)| Line {
                spans,
                paragraph: line.paragraph.clone(),
                // Only the first line of a wrapped paragraph is its first line.
                first: line.first && i == 0,
                continued: i + 1 < count,
            })
            .collect()
    };

    if spans.is_empty() {
        return as_lines(vec![Vec::new()]);
    }
    if spans.len() == 1 {
        return as_lines(
            wrap_line(&spans[0].text, width, f, &setting)
                .into_iter()
                .map(|text| vec![spans[0].restyled(text)])
                .collect(),
        );
    }

    // Which run each character came from, so the wrapped lines can be
    // reassembled with their styles.
    let mut owner: Vec<usize> = Vec::new();
    let mut flat = String::new();
    for (i, s) in spans.iter().enumerate() {
        for c in s.text.chars() {
            // A stack is one word, whatever blanks it holds.
            flat.push(if s.stack.is_some() && c == ' ' {
                '_'
            } else {
                c
            });
            owner.push(i);
        }
    }

    let mut out: Vec<Vec<Span>> = Vec::new();
    let mut at = 0usize;
    // Indexed by position: `chars().nth` from the start for every line is
    // quadratic in a long text.
    let flat_chars: Vec<char> = flat.chars().collect();
    for (n, wrapped) in wrap_line(&flat, width, f, &setting).into_iter().enumerate() {
        let count = wrapped.chars().count();
        // wrap_line only ever drops blanks at a break, so walk past them.
        while n > 0 && at < owner.len() && matches!(char_at(&flat_chars, at), Some(' ' | '\t')) {
            at += 1;
        }
        let mut runs: Vec<Span> = Vec::new();
        let mut previous = None;
        for (k, c) in wrapped.chars().enumerate() {
            let i = owner.get(at + k).copied().unwrap_or(spans.len() - 1);
            // A stack is drawn from its parts, so it is one run, once.
            if spans[i].stack.is_some() {
                if previous != Some(i) {
                    runs.push(spans[i].restyled(spans[i].text.clone()));
                }
            } else {
                match runs.last_mut() {
                    Some(last) if last.same_style(&spans[i]) => last.text.push(c),
                    _ => runs.push(spans[i].restyled(c.to_string())),
                }
            }
            previous = Some(i);
        }
        at += count;
        out.push(runs);
    }
    as_lines(out)
}

/// Split into words, runs of spaces and single tabs.
fn split_keeping_blanks(line: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut previous = None;
    for (i, c) in line.char_indices() {
        let kind = (c == ' ', c == '\t');
        if previous.is_some_and(|p| p != kind || c == '\t') {
            parts.push(&line[start..i]);
            start = i;
        }
        previous = Some(kind);
    }
    if start < line.len() {
        parts.push(&line[start..]);
    }
    parts
}

/// Expand the `%%` escapes shared by TEXT, ATTRIB and MTEXT.
pub fn decode_special(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' || chars.peek() != Some(&'%') {
            out.push(c);
            continue;
        }
        chars.next(); // second '%'
        match chars.next() {
            Some('d') | Some('D') => out.push('\u{00B0}'), // degree
            Some('p') | Some('P') => out.push('\u{00B1}'), // plus/minus
            // Diameter. U+2300 is the strictly correct sign, and the bundled
            // stroke font has it, but none of Arimo, Tinos or Cousine does and
            // a missing glyph renders as tofu. The Latin-1 stroked O is in all
            // four and looks the same at drawing sizes.
            Some('c') | Some('C') => out.push('\u{00D8}'),
            // %%u, %%o and %%k toggle under/over/strike; we drop the styling.
            Some('u') | Some('U') | Some('o') | Some('O') | Some('k') | Some('K') => {}
            Some('%') => out.push('%'),
            // %%nnn: the character of that number, three digits.
            Some(d) if d.is_ascii_digit() => {
                let mut code = d.to_digit(10).unwrap_or(0);
                let mut digits = 1;
                while digits < 3 {
                    match chars.peek().and_then(|c| c.to_digit(10)) {
                        Some(n) => {
                            code = code * 10 + n;
                            chars.next();
                            digits += 1;
                        }
                        None => break,
                    }
                }
                if let Some(c) = u8::try_from(code).ok().and_then(windows_1252) {
                    out.push(c);
                }
            }
            Some(other) => {
                out.push('%');
                out.push('%');
                out.push(other);
            }
            None => out.push_str("%%"),
        }
    }
    out
}

/// A Windows-1252 byte as a character; None for a control character or
/// one of the five the code page leaves out.
fn windows_1252(b: u8) -> Option<char> {
    const HIGH: [u16; 32] = [
        0x20AC, 0, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
        0x0152, 0, 0x017D, 0, 0, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC,
        0x2122, 0x0161, 0x203A, 0x0153, 0, 0x017E, 0x0178,
    ];
    match b {
        0..=0x1F | 0x7F => None,
        0x80..=0x9F => {
            char::from_u32(u32::from(HIGH[usize::from(b - 0x80)])).filter(|&c| c != '\0')
        }
        _ => Some(char::from(b)),
    }
}

/// MTEXT as plain lines: the formatting gone, a stack as `a/b`.
pub fn mtext_lines(raw: &str) -> Vec<String> {
    mtext_spans(raw)
        .into_iter()
        .map(|line| line.spans.into_iter().map(|s| s.text).collect())
        .collect()
}

/// A colour named by an MTEXT escape.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SpanColor {
    Index(u8),
    Rgb(u8, u8, u8),
}

/// A height named by an MTEXT escape: a multiple of the entity's, or absolute.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SpanHeight {
    Factor(f64),
    Absolute(f64),
}

/// Paragraph settings from an MTEXT `\p` code.
///
/// `l` is a left indent applying to every line, `i` an extra indent on the
/// first line, `r` a right margin, `t` a list of tab stops, `q` the
/// justification, `sm`/`se` the line spacing and `b`/`a` the space between
/// paragraphs. Distances are drawing units,
/// or multiples of the entity's text height when `scaled` (the `x` flag).
#[derive(Clone, Debug, PartialEq)]
pub struct Paragraph {
    pub indent: f64,
    pub first_indent: f64,
    pub right: f64,
    /// Ascending. Shared: every line of the paragraph carries it.
    pub tabs: Arc<[f64]>,
    /// `q`: the lines aligned in the box this way rather than by the
    /// attachment point (justified and distributed taken as left).
    pub align: Option<HAlign>,
    /// `qj`: wrapped lines are spread to the box.
    pub justified: bool,
    pub scaled: bool,
    /// Line advance in multiples of single spacing, in place of the
    /// entity's line spacing factor.
    pub spacing: Option<f64>,
    /// `b` and `a`: space above and below the paragraph, on top of the line
    /// advance.
    pub before: f64,
    pub after: f64,
}

impl Paragraph {
    /// Drawing units per unit of `indent`, `right` and `tabs`.
    pub fn unit(&self, height: f64) -> f64 {
        if self.scaled { height } else { 1.0 }
    }
}

impl Default for Paragraph {
    fn default() -> Paragraph {
        Paragraph {
            indent: 0.0,
            first_indent: 0.0,
            right: 0.0,
            tabs: Arc::new([]),
            align: None,
            justified: false,
            scaled: false,
            spacing: None,
            before: 0.0,
            after: 0.0,
        }
    }
}

/// A stacked fraction from `\S`.
#[derive(Clone, Debug, PartialEq)]
pub struct Stack {
    pub upper: String,
    pub lower: String,
    pub kind: StackKind,
}

/// The character between a stack's parts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackKind {
    /// `/`: one above the other across a bar.
    Fraction,
    /// `#`: side by side across a slash.
    Diagonal,
    /// `^`: one above the other, no bar, left-aligned (tolerances).
    Tolerance,
}

/// One laid-out line: its runs and the paragraph settings in force.
#[derive(Clone, Debug, Default)]
pub struct Line {
    pub spans: Vec<Span>,
    pub paragraph: Paragraph,
    /// This line begins a paragraph, so the first-line indent applies.
    pub first: bool,
    /// Broken here by wrapping: the paragraph goes on in the next line.
    pub continued: bool,
}

/// A run of MTEXT with uniform styling.
#[derive(Clone, Debug, PartialEq)]
pub struct Span {
    pub text: String,
    /// Colour override from `\C` or `\c`. None means the entity's own.
    pub color: Option<SpanColor>,
    /// Face override from `\f` or `\F`. None means the entity's own style.
    pub face: Option<Face>,
    pub height: SpanHeight,
    pub underline: bool,
    pub overline: bool,
    pub strike: bool,
    /// `\W`: a width factor in place of the style's.
    pub width: Option<f64>,
    /// `\Q`: an oblique angle (radians) in place of the style's.
    pub oblique: Option<f64>,
    /// `\T`: each character's advance times this.
    pub tracking: Option<f64>,
    /// `\S`: drawn as a stack; `text` holds it as `upper/lower`.
    pub stack: Option<Stack>,
}

impl Default for Span {
    fn default() -> Span {
        Span {
            text: String::new(),
            color: None,
            face: None,
            height: SpanHeight::Factor(1.0),
            underline: false,
            overline: false,
            strike: false,
            width: None,
            oblique: None,
            tracking: None,
            stack: None,
        }
    }
}

impl Span {
    pub fn same_style(&self, other: &Span) -> bool {
        self.color == other.color
            && self.face == other.face
            && self.height == other.height
            && self.underline == other.underline
            && self.overline == other.overline
            && self.strike == other.strike
            && self.width == other.width
            && self.oblique == other.oblique
            && self.tracking == other.tracking
            && self.stack.is_none()
            && other.stack.is_none()
    }

    /// This run's style around `text`. Not `..self.clone()`, which copies this
    /// run's whole text for each line cut from it.
    pub fn restyled(&self, text: String) -> Span {
        Span {
            text,
            color: self.color,
            face: self.face,
            height: self.height,
            underline: self.underline,
            overline: self.overline,
            strike: self.strike,
            width: self.width,
            oblique: self.oblique,
            tracking: self.tracking,
            stack: self.stack.clone(),
        }
    }
}

/// Strip MTEXT inline formatting and split into lines of styled runs.
///
/// Colour, height and the three rules (under, over, strike) are kept, since
/// they change what the sheet says: a legend entry written in colour 30 and
/// underlined is not the same as the body text around it. A font change picks
/// which bundled face draws the run (DESIGN.md section 5.3); width factor,
/// oblique and tracking style the runs; a stack is a span of its own;
/// paragraph indents, tabs and justification are read. A run's vertical
/// alignment (`\A`) is dropped.
pub fn mtext_spans(raw: &str) -> Vec<Line> {
    let mut lines: Vec<Line> = vec![Line {
        first: true,
        ..Line::default()
    }];
    let mut style = Span::default();
    // Braces scope a style change; the stack restores what was in force.
    let mut stack: Vec<Span> = Vec::new();
    let mut chars = raw.chars().peekable();
    let mut scaled = false;

    // Collect the characters up to the ';' that closes a setting.
    let argument = |chars: &mut std::iter::Peekable<std::str::Chars>| {
        let mut body = String::new();
        for ch in chars.by_ref() {
            if ch == ';' {
                break;
            }
            body.push(ch);
        }
        body
    };

    let push_char = |lines: &mut Vec<Line>, style: &Span, c: char| {
        let line = &mut lines.last_mut().unwrap().spans;
        match line.last_mut() {
            Some(last) if last.same_style(style) => last.text.push(c),
            _ => {
                let mut s = style.clone();
                s.text.push(c);
                line.push(s);
            }
        }
    };
    let push_str = |lines: &mut Vec<Line>, style: &Span, s: &str| {
        for c in s.chars() {
            push_char(lines, style, c);
        }
    };

    while let Some(c) = chars.next() {
        match c {
            '{' => stack.push(style.clone()),
            '}' => style = stack.pop().unwrap_or_default(),
            '\\' => {
                let Some(code) = chars.next() else { break };
                match code {
                    // `\X` splits a dimension's text above and below its
                    // line: a line break here.
                    'P' | 'X' => {
                        // A new paragraph keeps the settings in force.
                        let paragraph = lines.last().unwrap().paragraph.clone();
                        lines.push(Line {
                            paragraph,
                            first: true,
                            ..Line::default()
                        });
                    }
                    // Escaped literals.
                    '\\' => push_char(&mut lines, &style, '\\'),
                    '{' => push_char(&mut lines, &style, '{'),
                    '}' => push_char(&mut lines, &style, '}'),
                    '~' => push_char(&mut lines, &style, '\u{00A0}'),
                    // Stacked fraction: \S<upper>/<lower>; (or # or ^), a
                    // span of its own.
                    'S' => {
                        let body = argument(&mut chars);
                        let Some(at) = body.find(['/', '#', '^']) else {
                            push_str(&mut lines, &style, &body);
                            continue;
                        };
                        let kind = match &body[at..at + 1] {
                            "#" => StackKind::Diagonal,
                            "^" => StackKind::Tolerance,
                            _ => StackKind::Fraction,
                        };
                        let (upper, lower) = (&body[..at], &body[at + 1..]);
                        let text = if lower.is_empty() {
                            upper.to_string()
                        } else {
                            format!("{upper}/{lower}")
                        };
                        lines.last_mut().unwrap().spans.push(Span {
                            text,
                            stack: Some(Stack {
                                upper: upper.to_string(),
                                lower: lower.to_string(),
                                kind,
                            }),
                            ..style.clone()
                        });
                    }
                    // Colour by index, and by true colour.
                    'C' => {
                        let body = argument(&mut chars);
                        // 0 is ByBlock and 256 ByLayer: back to the entity's
                        // own colour either way.
                        style.color = match body.trim().parse::<u32>() {
                            Ok(0) | Ok(256) | Err(_) => None,
                            Ok(n) => Some(SpanColor::Index(n.min(255) as u8)),
                        };
                    }
                    'c' => {
                        let body = argument(&mut chars);
                        style.color = body.trim().parse::<u32>().ok().map(|n| {
                            // Stored as 0x00BBGGRR, the way AutoCAD writes it.
                            SpanColor::Rgb(
                                (n & 0xFF) as u8,
                                ((n >> 8) & 0xFF) as u8,
                                ((n >> 16) & 0xFF) as u8,
                            )
                        });
                    }
                    // `\H2x;` is twice the current height, `\H2;` is two units.
                    'H' => {
                        let body = argument(&mut chars);
                        let relative = body.ends_with('x') || body.ends_with('X');
                        let n: f64 = body
                            .trim_end_matches(['x', 'X'])
                            .trim()
                            .parse()
                            .unwrap_or(1.0);
                        if n.is_finite() && n > 0.0 {
                            style.height = if relative {
                                match style.height {
                                    // Nested relative changes compound.
                                    SpanHeight::Factor(f) => SpanHeight::Factor(f * n),
                                    SpanHeight::Absolute(h) => SpanHeight::Absolute(h * n),
                                }
                            } else {
                                SpanHeight::Absolute(n)
                            };
                        }
                    }
                    'p' => {
                        let body = argument(&mut chars);
                        scaled |= body.starts_with(['x', 'X']);
                        parse_paragraph(&mut lines.last_mut().unwrap().paragraph, &body);
                    }
                    // A font change. `\f` names a typeface, `\F` a font file;
                    // AutoCAD exports the first and parses both. The name
                    // decides which of the bundled faces draws the run, and it
                    // is the code that puts a condensed face on exactly the
                    // title-block fields that collide when it is ignored.
                    'f' => {
                        let body = argument(&mut chars);
                        style.face = Some(super::font::resolve_override(&body));
                    }
                    'F' => {
                        let body = argument(&mut chars);
                        style.face = Some(super::font::resolve_file(&body));
                    }
                    // Width factor, oblique (degrees) and tracking.
                    'W' | 'Q' | 'T' => {
                        let body = argument(&mut chars);
                        let n = body.trim().trim_end_matches(['x', 'X']).parse::<f64>().ok();
                        let n = n.filter(|n| n.is_finite());
                        match code {
                            'W' => style.width = n.filter(|n| *n > 0.0).or(style.width),
                            'Q' => {
                                style.oblique = n
                                    .map(|d| d.clamp(-85.0, 85.0).to_radians())
                                    .or(style.oblique)
                            }
                            _ => style.tracking = n.map(|t| t.clamp(0.75, 4.0)).or(style.tracking),
                        }
                    }
                    // A run's vertical alignment against taller ones.
                    'A' | 'h' => {
                        argument(&mut chars);
                    }
                    // `\U+XXXX` is how a codepoint outside the drawing's code
                    // page is written. Left undecoded it shows as literal text.
                    'U' if chars.peek() == Some(&'+') => {
                        chars.next();
                        let mut hex = String::new();
                        for _ in 0..4 {
                            match chars.peek() {
                                Some(c) if c.is_ascii_hexdigit() => {
                                    hex.push(*c);
                                    chars.next();
                                }
                                _ => break,
                            }
                        }
                        match u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                            Some(c) => push_char(&mut lines, &style, c),
                            None => {
                                push_str(&mut lines, &style, "\\U+");
                                push_str(&mut lines, &style, &hex);
                            }
                        }
                    }
                    'L' => style.underline = true,
                    'l' => style.underline = false,
                    'O' => style.overline = true,
                    'o' => style.overline = false,
                    'K' => style.strike = true,
                    'k' => style.strike = false,
                    'N' => {}
                    other => push_char(&mut lines, &style, other),
                }
            }
            // A raw line feed is a soft line break; the carriage return of a
            // CR LF pair says nothing.
            '\n' => {
                let paragraph = lines.last().unwrap().paragraph.clone();
                lines.push(Line {
                    paragraph,
                    ..Line::default()
                });
            }
            '\r' => {}
            c => push_char(&mut lines, &style, c),
        }
    }

    for line in &mut lines {
        // Once `x` is used anywhere, every paragraph's values are scaled.
        line.paragraph.scaled = scaled;
        for span in line.spans.iter_mut() {
            span.text = decode_special(&span.text);
            if let Some(s) = &mut span.stack {
                s.upper = decode_special(&s.upper);
                s.lower = decode_special(&s.lower);
            }
        }
        line.spans.retain(|s| !s.text.is_empty());
    }
    lines
}

/// Apply an MTEXT `\p` argument list, `xi-3,l4,t4` and the like, on top of
/// the settings in force. The leading `x` is read by the caller. Anything
/// unrecognised is skipped.
///
/// After `t`, further numbers are further stops; `r`, `c` and `d` before one
/// make it a right, centre or decimal stop, which are not laid out.
fn parse_paragraph(p: &mut Paragraph, body: &str) {
    let number = |s: &str| s.trim().parse::<f64>().ok().filter(|v| v.is_finite());
    let mut tabs: Option<Vec<f64>> = None;
    let mut in_tabs = false;
    for part in body.trim_start_matches(['x', 'X']).split(',') {
        let part = part.trim();
        let Some(key) = part.chars().next() else {
            continue;
        };
        let value = part[key.len_utf8()..].trim();
        if in_tabs {
            if let Some(v) = number(part) {
                tabs.get_or_insert_default().push(v);
                continue;
            }
            if matches!(key, 'r' | 'c' | 'd' | 'D') && number(value).is_some() {
                continue;
            }
            in_tabs = false;
        }
        match key {
            'i' => p.first_indent = number(value).unwrap_or(0.0),
            'l' => p.indent = number(value).unwrap_or(0.0),
            'r' => p.right = number(value).unwrap_or(0.0),
            // A `*` resets, as anything that is no number does.
            'b' => p.before = number(value).unwrap_or(0.0).max(0.0),
            'a' => p.after = number(value).unwrap_or(0.0).max(0.0),
            'q' => {
                p.justified = value == "j";
                p.align = match value {
                    "c" => Some(HAlign::Center),
                    "r" => Some(HAlign::Right),
                    "l" | "j" | "d" => Some(HAlign::Left),
                    _ => None,
                }
            }
            // `s*` resets; "at least" (`sa`) is left as it is.
            's' => match value.chars().next() {
                // The range the values are held to.
                Some('m' | 'e') => {
                    p.spacing = number(&value[1..]).map(|v| v.clamp(0.25, 4.0));
                }
                Some('*') => p.spacing = None,
                _ => {}
            },
            't' => {
                in_tabs = true;
                let list = tabs.get_or_insert_default();
                // A stop can carry a trailing alignment letter.
                let value = value.trim_end_matches(|c: char| c.is_ascii_alphabetic());
                if let Some(v) = number(value) {
                    list.push(v);
                }
            }
            _ => {}
        }
    }
    if let Some(mut list) = tabs {
        list.sort_by(f64::total_cmp);
        p.tabs = list.into();
    }
}

/// Vertical offset of the first baseline from the attachment point, and the
/// horizontal alignment implied by an MTEXT attachment code (1..=9).
///
/// `below` is how far the last baseline is under the first. Returns
/// `(h_align, first_baseline_dy)` where dy is added to the anchor's y.
pub fn mtext_layout(attachment: u8, height: f64, below: f64) -> (HAlign, f64) {
    let h = match attachment {
        1 | 4 | 7 => HAlign::Left,
        2 | 5 | 8 => HAlign::Center,
        _ => HAlign::Right,
    };
    // Text grows downward from the first baseline.
    let dy = match attachment {
        1..=3 => -height,                    // top row
        4..=6 => below / 2.0 - height / 2.0, // middle row
        _ => below,                          // bottom row
    };
    (h, dy)
}

/// Serialise runs into the wire format: fixed records plus a UTF-8 string blob.
///
/// Record layout, little-endian, `TEXT_RECORD_BYTES` each:
/// `f32 x, y, ux, uy, vx, vy | u32 rgba, attr, strOffset | u16 strLen | u8 hAlign, vAlign | u32 order | u8 face | u8 searchOnly | u16 clip`
#[cfg(test)]
pub fn encode(runs: &[TextRun], origin: [f64; 2]) -> (Vec<u8>, Vec<u8>) {
    encode_with_search(runs, &[], origin)
}

/// [`encode`], then the `searched` runs: text drawn as strokes, which the
/// page cannot lay out as glyphs but can search. Their records have
/// `searchOnly` 1 and are not drawn.
pub fn encode_with_search(
    runs: &[TextRun],
    searched: &[TextRun],
    origin: [f64; 2],
) -> (Vec<u8>, Vec<u8>) {
    let all = runs.len() + searched.len();
    let mut records = Vec::with_capacity(all * TEXT_RECORD_BYTES);
    let mut blob: Vec<u8> = Vec::new();

    for (r, search_only) in runs
        .iter()
        .map(|r| (r, false))
        .chain(searched.iter().map(|r| (r, true)))
    {
        let bytes = r.text.as_bytes();
        // A single run longer than u16 is pathological; clamp on a char
        // boundary so the blob stays valid UTF-8.
        let mut len = bytes.len().min(u16::MAX as usize);
        while len > 0 && !r.text.is_char_boundary(len) {
            len -= 1;
        }
        let offset = blob.len() as u32;
        blob.extend_from_slice(&bytes[..len]);

        records.extend_from_slice(&((r.x - origin[0]) as f32).to_le_bytes());
        records.extend_from_slice(&((r.y - origin[1]) as f32).to_le_bytes());
        for c in [r.u[0], r.u[1], r.v[0], r.v[1]] {
            records.extend_from_slice(&(c as f32).to_le_bytes());
        }
        records.extend_from_slice(&r.rgba.to_le_bytes());
        records.extend_from_slice(&r.attr.to_le_bytes());
        records.extend_from_slice(&offset.to_le_bytes());
        records.extend_from_slice(&(len as u16).to_le_bytes());
        records.push(r.h_align as u8);
        records.push(r.v_align as u8);
        records.extend_from_slice(&r.order.to_le_bytes());
        records.push(r.face.to_byte());
        records.push(u8::from(search_only));
        records.extend_from_slice(&r.clip.to_le_bytes());
    }

    debug_assert_eq!(records.len(), all * TEXT_RECORD_BYTES);
    (records, blob)
}

#[cfg(test)]
mod spans {
    use super::*;

    fn one_line(raw: &str) -> Line {
        let mut lines = mtext_spans(raw);
        assert_eq!(lines.len(), 1, "{raw:?} gave {} lines", lines.len());
        lines.remove(0)
    }

    fn one(raw: &str) -> Vec<Span> {
        one_line(raw).spans
    }

    #[test]
    fn plain_text_is_one_unstyled_run() {
        let s = one("PLANCHER HAUT");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].text, "PLANCHER HAUT");
        assert_eq!(s[0].color, None);
        assert_eq!(s[0].height, SpanHeight::Factor(1.0));
        assert!(!s[0].underline);
    }

    #[test]
    fn a_colour_escape_styles_what_follows_it() {
        // As a title block writes its heading.
        let s = one("\\pxqc;{\\fArial Nova|b0|i1|c0|p34;\\L\\C30;PLAN DU REZ-DE-CHAUSSEE}");
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].text, "PLAN DU REZ-DE-CHAUSSEE");
        assert_eq!(s[0].color, Some(SpanColor::Index(30)));
        assert!(s[0].underline);
    }

    /// `\F` carries a code page, and may name a big font, after the file.
    #[test]
    fn a_font_file_override_is_read_up_to_its_code_page() {
        use super::super::font::ShapeFont;
        for raw in ["\\Fsimplex|c0;A", "\\Fsimplex.shx,bigfont.shx|c0;A"] {
            let s = one(raw);
            assert_eq!(s[0].face, Some(Face::Stroke(ShapeFont::Simplex)), "{raw}");
        }
    }

    #[test]
    fn a_brace_scopes_the_style_it_sets() {
        let s = one("garage {\\H0.75x;(existant)} suite");
        assert_eq!(s.len(), 3, "{s:?}");
        assert_eq!(s[0].text, "garage ");
        assert_eq!(s[0].height, SpanHeight::Factor(1.0));
        assert_eq!(s[1].text, "(existant)");
        assert_eq!(s[1].height, SpanHeight::Factor(0.75));
        // Closing the brace puts the earlier height back.
        assert_eq!(s[2].text, " suite");
        assert_eq!(s[2].height, SpanHeight::Factor(1.0));
    }

    #[test]
    fn a_height_without_x_is_an_absolute_height() {
        let s = one("a{\\H2.5;big}");
        assert_eq!(s[1].height, SpanHeight::Absolute(2.5));
    }

    #[test]
    fn colour_zero_and_two_five_six_fall_back_to_the_entity() {
        assert_eq!(one("{\\C256;x}")[0].color, None);
        assert_eq!(one("{\\C0;x}")[0].color, None);
        assert_eq!(one("{\\C7;x}")[0].color, Some(SpanColor::Index(7)));
    }

    #[test]
    fn a_true_colour_escape_reads_as_rgb() {
        // \c is written as 0x00BBGGRR.
        assert_eq!(
            one("{\\c255;x}")[0].color,
            Some(SpanColor::Rgb(255, 0, 0)),
            "low byte is red"
        );
    }

    #[test]
    fn paragraph_breaks_still_split_lines_and_keep_the_style() {
        let lines = mtext_spans("{\\C7;first\\Psecond}");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].spans[0].text, "first");
        assert_eq!(lines[1].spans[0].text, "second");
        assert_eq!(lines[1].spans[0].color, Some(SpanColor::Index(7)));
    }

    #[test]
    fn the_plain_line_view_matches_the_spans() {
        let raw = "chaufferie\\P{\\H0.66667x;< à 70KW}";
        assert_eq!(mtext_lines(raw), vec!["chaufferie", "< à 70KW"]);
    }

    #[test]
    fn paragraph_settings_are_read_from_the_p_code() {
        // As a bulleted note block writes it.
        let line = one_line("\\pxi-3,l4,t4;-\tsomething");
        assert_eq!(line.paragraph.first_indent, -3.0);
        assert_eq!(line.paragraph.indent, 4.0);
        assert_eq!(*line.paragraph.tabs, [4.0]);
        // The tab itself stays in the text for the layout to act on.
        let text: String = line.spans.iter().map(|s| s.text.as_str()).collect();
        assert!(text.contains('\t'), "{text:?}");
    }

    #[test]
    fn several_tab_stops_are_read_in_order() {
        let line = one_line("\\pt10,t30,t20;a");
        assert_eq!(*line.paragraph.tabs, [10.0, 20.0, 30.0]);
    }

    #[test]
    fn an_unreadable_paragraph_code_leaves_the_defaults() {
        let line = one_line("\\pz9,qy;a");
        assert_eq!(line.paragraph, Paragraph::default());
        assert_eq!(line.spans[0].text, "a");
    }

    #[test]
    fn a_paragraph_says_how_its_lines_align() {
        assert_eq!(one_line("\\pxqc;a").paragraph.align, Some(HAlign::Center));
        assert_eq!(one_line("\\pxqr;a").paragraph.align, Some(HAlign::Right));
        assert_eq!(one_line("\\pxqj;a").paragraph.align, Some(HAlign::Left));
    }

    #[test]
    fn width_oblique_and_tracking_style_the_runs_they_open() {
        let spans = one(r"{\T2;tracked} {\W0.5;half} {\Q20;slant}");
        let get = |t: &str| spans.iter().find(|s| s.text == t).unwrap().clone();
        assert_eq!(get("tracked").tracking, Some(2.0));
        assert_eq!(get("half").width, Some(0.5));
        assert!((get("slant").oblique.unwrap() - 20f64.to_radians()).abs() < 1e-12);
        assert_eq!(get(" ").width, None);
    }

    #[test]
    fn a_stack_is_a_span_of_its_own() {
        let spans = one(r"1\S1/2;in \S+0.1^-0.2;\S3#4;");
        let stacks: Vec<_> = spans.iter().filter_map(|s| s.stack.clone()).collect();
        assert_eq!(
            stacks,
            vec![
                Stack {
                    upper: "1".into(),
                    lower: "2".into(),
                    kind: StackKind::Fraction
                },
                Stack {
                    upper: "+0.1".into(),
                    lower: "-0.2".into(),
                    kind: StackKind::Tolerance
                },
                Stack {
                    upper: "3".into(),
                    lower: "4".into(),
                    kind: StackKind::Diagonal
                },
            ]
        );
        assert_eq!(spans[0].text, "1");
    }

    #[test]
    fn paragraph_settings_carry_to_the_next_line() {
        let lines = mtext_spans("\\pl4;first\\Psecond");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1].paragraph.indent, 4.0);
        assert!(lines[1].first, "a P break starts a new paragraph");
    }

    #[test]
    fn styled_runs_wrap_as_one_line_of_text() {
        let f = Metrics::for_face(Face::TrueType(super::super::font::TrueTypeFace {
            family: super::super::font::Family::Mono,
            bold: false,
            italic: false,
        }));
        let line = one_line("{\\C7;aaaa }bbbb cccc");
        // "aaaa bbbb" is 9 characters, "aaaa bbbb cccc" is 14.
        let wrapped = wrap_spans(&line, 10.0 * f.advance('a') / WRAP_SLACK, 1.0, 1.0, &f);
        assert_eq!(wrapped.len(), 2, "{wrapped:?}");
        let text: String = wrapped[0].spans.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(text, "aaaa bbbb");
        // The colour survives the split.
        assert_eq!(wrapped[0].spans[0].color, Some(SpanColor::Index(7)));
        assert_eq!(wrapped[0].spans[1].color, None);
        // Only the first of the wrapped lines starts the paragraph.
        assert!(wrapped[0].first);
        assert!(!wrapped[1].first);
    }
}

#[cfg(test)]
mod wrapping {
    use super::super::font::{Family, TrueTypeFace};
    use super::*;

    /// A paragraph with no settings, in text one unit tall.
    fn wrap_line(line: &str, width: f64, f: &Metrics) -> Vec<String> {
        let setting = Setting {
            paragraph: &Paragraph::default(),
            height: 1.0,
            size: 1.0,
            first: true,
        };
        super::wrap_line(line, width, f, &setting)
    }

    fn wrap_spans(line: &Line, width: f64, f: &Metrics) -> Vec<Line> {
        super::wrap_spans(line, width, 1.0, 1.0, f)
    }

    /// The bundled monospaced face, so a box width can be stated in characters.
    fn fixed() -> Metrics {
        Metrics::for_face(Face::TrueType(TrueTypeFace {
            family: Family::Mono,
            bold: false,
            italic: false,
        }))
    }

    /// Each wrapped line looked up the character at its start by counting from
    /// the start of the text: a long paragraph in several runs was quadratic.
    #[test]
    fn a_long_paragraph_of_several_runs_is_wrapped_in_linear_time() {
        let f = fixed();
        let paragraph =
            |words: usize| format!("{{\\C7;{}}}{}", "ab ".repeat(words), "cd ".repeat(words));
        // The steps of the character lookups, counted rather than timed: linear
        // is a ratio of 2 for twice the words, the quadratic step this guards
        // against 4.
        let counted = |raw: &str| {
            let lines = mtext_spans(raw);
            STEPS.with(|n| n.set(0));
            let wrapped = wrap_spans(&lines[0], box_for(5), &f);
            (STEPS.with(std::cell::Cell::get), wrapped)
        };
        let (half, _) = counted(&paragraph(40_000));
        let (whole, wrapped) = counted(&paragraph(80_000));
        assert!(half > 0, "no lookup was counted");
        assert!(whole * 2 < half * 5, "{whole} steps against {half}");
        // Five characters to a line holds "ab ab" and "cd cd": one word is
        // always left over to the next line's start.
        assert!(wrapped.len() > 30_000, "{} lines", wrapped.len());
        let first: String = wrapped[0].spans.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(first, "ab ab");
    }

    /// A box, in cap heights, that admits exactly `chars` monospaced characters
    /// once `WRAP_SLACK` has been applied. The half-character keeps the
    /// comparison off an exact float boundary.
    fn box_for(chars: usize) -> f64 {
        (chars as f64 + 0.5) * fixed().advance('a') / WRAP_SLACK
    }

    #[test]
    fn a_paragraph_breaks_at_spaces() {
        let f = fixed();
        // "the quick brown fox" is 19 characters; adding " jumps" is 25.
        let lines = wrap_line("the quick brown fox jumps", box_for(20), &f);
        assert_eq!(lines, vec!["the quick brown fox", "jumps"]);
    }

    #[test]
    fn a_line_that_fits_is_left_alone() {
        let f = fixed();
        assert_eq!(wrap_line("short", box_for(20), &f), vec!["short"]);
        // No box width means no wrapping at all.
        assert_eq!(wrap_line("a very long line indeed", 0.0, &f).len(), 1);
    }

    #[test]
    fn a_word_too_long_for_the_box_overflows_it_rather_than_splitting() {
        let f = fixed();
        // The scale bar case: "10m" needs three characters in a two-character
        // box, and measures wider still once substituted. AutoCAD leaves it.
        assert_eq!(wrap_line("10m", box_for(2), &f), vec!["10m"]);
        assert_eq!(
            wrap_line("antidisestablishmentarianism", box_for(6), &f),
            vec!["antidisestablishmentarianism"]
        );
        // Following words still wrap normally.
        let lines = wrap_line("antidisestablishmentarianism is long", box_for(6), &f);
        assert_eq!(lines.len(), 3, "{lines:?}");
    }

    /// The slack that covers the difference between the drawing's font and the
    /// substitute: overflowing a box by a fraction is a blemish, but wrapping a
    /// line AutoCAD keeps whole moves everything below it.
    #[test]
    fn a_line_that_only_just_overflows_is_left_alone() {
        let f = fixed();
        let w = f.advance('a');
        // Eight characters against a box of exactly eight, then shrunk by less
        // than the slack allows.
        assert_eq!(
            wrap_line("aaaa bbb", 8.0 * w / WRAP_SLACK, &f),
            vec!["aaaa bbb"]
        );
        // Well past the slack, and it breaks.
        assert_eq!(wrap_line("aaaa bbb", 5.0 * w, &f), vec!["aaaa", "bbb"]);
    }

    /// Where the widths are the font's own, a line over the box breaks.
    #[test]
    fn a_line_over_the_box_in_its_own_font_breaks() {
        let font = super::super::font::ShapeFont::Romans;
        let f = Metrics::for_face(Face::Stroke(font));
        let width = f.measure("aaaa bbb");
        assert_eq!(wrap_line("aaaa bbb", width, &f), vec!["aaaa bbb"]);
        assert_eq!(wrap_line("aaaa bbb", width * 0.97, &f), vec!["aaaa", "bbb"]);
        // A stroke font of unknown widths keeps the slack.
        let other = Metrics::for_face(Face::Stroke(Default::default()));
        let width = other.measure("aaaa bbb") * 0.97;
        assert_eq!(wrap_line("aaaa bbb", width, &other), vec!["aaaa bbb"]);
    }

    #[test]
    fn trailing_spaces_do_not_push_a_line_over() {
        let f = fixed();
        // "abcd" plus four spaces is twice the box; the spaces must not break
        // a line of their own.
        assert_eq!(wrap_line("abcd    ", box_for(4), &f), vec!["abcd    "]);
    }

    #[test]
    fn every_character_survives_the_wrap() {
        let f = fixed();
        let text = "PLANCHER HAUT SOUS-SOL - ISOLATION THERMIQUE 120mm";
        let joined = wrap_line(text, box_for(16), &f).join(" ");
        assert_eq!(
            joined.split_whitespace().collect::<Vec<_>>(),
            text.split_whitespace().collect::<Vec<_>>()
        );
    }

    /// Wrapping must not depend on the face having been measured by a host:
    /// the widths are compiled in, so the same text breaks the same way
    /// wherever it runs.
    #[test]
    fn wrapping_needs_nothing_from_the_host() {
        let text = "PLANCHER HAUT SOUS-SOL - ISOLATION THERMIQUE 120mm";
        for face in [
            Face::Stroke(Default::default()),
            Face::default(),
            Face::TrueType(TrueTypeFace {
                family: Family::Serif,
                bold: true,
                italic: false,
            }),
        ] {
            let m = Metrics::for_face(face);
            let lines = wrap_line(text, 20.0, &m);
            assert!(lines.len() > 1, "{face:?} did not wrap at all");
            assert_eq!(lines.join(" "), text);
        }
    }

    /// A proportional face breaks differently from a monospaced one, which is
    /// the whole reason for resolving the face before wrapping.
    #[test]
    fn the_face_decides_where_a_line_breaks() {
        // All narrow letters, so the proportional face is much the shorter.
        let text = "illilli illilli";
        let mono = fixed();
        let sans = Metrics::for_face(Face::default());
        assert!(
            sans.measure(text) < mono.measure(text),
            "narrow letters should measure less proportionally"
        );

        // A box between the two: wide enough for one line of the proportional
        // face, too narrow for one line of the fixed one.
        let box_cap = (sans.measure(text) + mono.measure(text)) / 2.0 / WRAP_SLACK;
        assert_eq!(wrap_line(text, box_cap, &sans), vec![text]);
        assert_eq!(wrap_line(text, box_cap, &mono), vec!["illilli", "illilli"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn special_codes_become_symbols() {
        assert_eq!(decode_special("45%%d"), "45\u{00B0}");
        assert_eq!(decode_special("%%p0.5"), "\u{00B1}0.5");
        assert_eq!(decode_special("%%c20"), "\u{00D8}20");
    }

    #[test]
    fn underline_toggles_vanish_without_eating_text() {
        assert_eq!(decode_special("%%uSOUS-SOL%%u"), "SOUS-SOL");
    }

    #[test]
    fn three_percent_signs_are_one() {
        // AutoCAD's control codes reference: %%% draws a single percent sign.
        assert_eq!(decode_special("50%%%"), "50%");
        assert_eq!(decode_special("%%%%c50"), "%%c50");
    }

    #[test]
    fn unknown_percent_codes_are_left_alone() {
        assert_eq!(decode_special("%%z"), "%%z");
        assert_eq!(decode_special("100% done"), "100% done");
    }

    #[test]
    fn a_percent_number_is_that_character() {
        assert_eq!(decode_special("%%176 %%065%%0661"), "° AB1");
        assert_eq!(decode_special("%%128"), "€");
        // A control character, or none at all, draws nothing.
        assert_eq!(decode_special("a%%009b%%999c"), "abc");
    }

    #[test]
    fn mtext_x_breaks_the_line() {
        assert_eq!(mtext_lines(r"above\Xbelow"), vec!["above", "below"]);
    }

    #[test]
    fn mtext_splits_on_paragraph_marks() {
        assert_eq!(mtext_lines(r"one\Ptwo\Pthree"), vec!["one", "two", "three"]);
    }

    #[test]
    fn mtext_drops_font_and_height_codes() {
        let raw = r"{\fArial|b0|i0|c0|p34;\H2.5;Salle de bains}";
        assert_eq!(mtext_lines(raw), vec!["Salle de bains"]);
    }

    #[test]
    fn mtext_drops_colour_and_width_codes() {
        assert_eq!(mtext_lines(r"\C1;RED\C256;back"), vec!["REDback"]);
        assert_eq!(mtext_lines(r"\W0.8;narrow"), vec!["narrow"]);
    }

    #[test]
    fn mtext_keeps_escaped_literals() {
        assert_eq!(mtext_lines(r"a\\b"), vec![r"a\b"]);
        assert_eq!(mtext_lines(r"a\{b\}"), vec!["a{b}"]);
    }

    #[test]
    fn mtext_stacked_fraction_degrades_to_a_slash() {
        assert_eq!(mtext_lines(r"\S1^2;"), vec!["1/2"]);
        assert_eq!(
            mtext_lines(r"niveau \S+0.00^-0.15; m"),
            vec!["niveau +0.00/-0.15 m"]
        );
    }

    #[test]
    fn mtext_handles_accented_content() {
        // This file is French; dropping non-ASCII would be very visible.
        assert_eq!(mtext_lines("Cuisine aménagée"), vec!["Cuisine aménagée"]);
    }

    #[test]
    fn mtext_decodes_codepoint_escapes() {
        assert_eq!(
            mtext_lines(r"Rez-de-chauss\U+00E9e"),
            vec!["Rez-de-chaussée"]
        );
        assert_eq!(mtext_lines(r"\U+00B10.5"), vec!["\u{00B1}0.5"]);
        // Lower-case hex and a following digit that is not part of the escape.
        assert_eq!(mtext_lines(r"\U+00e9tage 2"), vec!["étage 2"]);
    }

    #[test]
    fn a_malformed_codepoint_escape_is_left_visible() {
        assert_eq!(mtext_lines(r"\U+ZZZZ"), vec!["\\U+ZZZZ"]);
    }

    #[test]
    fn mtext_survives_a_truncated_escape() {
        assert_eq!(mtext_lines("abc\\"), vec!["abc"]);
        // Unterminated ';' code swallows the rest rather than panicking.
        assert_eq!(mtext_lines(r"\H2.5"), vec![""]);
    }

    #[test]
    fn attachment_maps_to_horizontal_alignment() {
        assert_eq!(mtext_layout(1, 1.0, 0.0).0, HAlign::Left);
        assert_eq!(mtext_layout(5, 1.0, 0.0).0, HAlign::Center);
        assert_eq!(mtext_layout(9, 1.0, 0.0).0, HAlign::Right);
    }

    #[test]
    fn top_attachment_puts_the_first_baseline_below_the_anchor() {
        let (_, dy) = mtext_layout(2, 2.0, 6.64);
        assert!((dy + 2.0).abs() < 1e-9, "dy {dy}");
    }

    #[test]
    fn bottom_attachment_puts_the_last_baseline_on_the_anchor() {
        let below = 6.64;
        let (_, dy) = mtext_layout(8, 2.0, below);
        let last = dy - below;
        assert!(last.abs() < 1e-9, "last baseline {last}");
    }

    #[test]
    fn middle_attachment_centres_the_block() {
        let below = 9.96;
        let height = 2.0;
        let (_, dy) = mtext_layout(5, height, below);
        let first = dy;
        let last = dy - below;
        // Cap-top of the first line and baseline of the last straddle the anchor.
        let centre = ((first + height) + last) / 2.0;
        assert!(centre.abs() < 1e-9, "block centre {centre}");
    }

    #[test]
    fn encode_produces_the_documented_stride_and_valid_utf8() {
        let runs = vec![
            TextRun {
                x: 10.0,
                y: 20.0,
                u: [2.5, 0.0],
                v: [0.0, 2.5],
                rgba: 0xFF00FF00,
                attr: 7,
                h_align: HAlign::Center,
                v_align: VAlign::Middle,
                text: "Chambre 1".into(),
                face: Face::default(),
                order: 1,
                clip: 0,
            },
            TextRun {
                x: 0.0,
                y: 0.0,
                u: [-0.5, 0.0],
                v: [0.25, -1.0],
                rgba: 0,
                attr: 0,
                h_align: HAlign::Left,
                v_align: VAlign::Baseline,
                text: "aménagée".into(),
                face: Face::default(),
                order: 2,
                clip: 3,
            },
        ];
        let (rec, blob) = encode(&runs, [0.0, 0.0]);
        assert_eq!(rec.len(), 2 * TEXT_RECORD_BYTES);
        assert_eq!(std::str::from_utf8(&blob).unwrap(), "Chambre 1aménagée");

        // Second record's offset must point at the second string.
        let off = u32::from_le_bytes(
            rec[TEXT_RECORD_BYTES + 32..TEXT_RECORD_BYTES + 36]
                .try_into()
                .unwrap(),
        );
        let len = u16::from_le_bytes(
            rec[TEXT_RECORD_BYTES + 36..TEXT_RECORD_BYTES + 38]
                .try_into()
                .unwrap(),
        );
        assert_eq!(
            std::str::from_utf8(&blob[off as usize..off as usize + len as usize]).unwrap(),
            "aménagée"
        );
        assert_eq!(rec[TEXT_RECORD_BYTES + 38], HAlign::Left as u8);
        assert_eq!(rec[TEXT_RECORD_BYTES + 39], VAlign::Baseline as u8);
        // The frame after the anchor: a mirrored, slanted one survives.
        let f = |at: usize| f32::from_le_bytes(rec[at..at + 4].try_into().unwrap());
        let at = TEXT_RECORD_BYTES + 8;
        assert_eq!(
            [f(at), f(at + 4), f(at + 8), f(at + 12)],
            [-0.5, 0.0, 0.25, -1.0]
        );
        // The clip region last, little-endian.
        assert_eq!(rec[TEXT_RECORD_BYTES + 46..TEXT_RECORD_BYTES + 48], [3, 0]);
    }

    #[test]
    fn encode_subtracts_the_origin() {
        let runs = vec![TextRun {
            x: 6_500_000.0,
            y: 100.0,
            u: [1.0, 0.0],
            v: [0.0, 1.0],
            rgba: 0,
            attr: 0,
            h_align: HAlign::Left,
            v_align: VAlign::Baseline,
            text: "x".into(),
            face: Face::default(),
            order: 1,
            clip: 0,
        }];
        let (rec, _) = encode(&runs, [6_500_000.0, 0.0]);
        let x = f32::from_le_bytes(rec[0..4].try_into().unwrap());
        assert!(
            x.abs() < 1e-3,
            "x {x} should be near zero after the origin shift"
        );
    }
}
