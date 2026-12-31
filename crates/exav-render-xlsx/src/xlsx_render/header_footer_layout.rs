// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use crate::xlsx_render::{Align, TextValign};

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterLine {
    pub runs: Vec<HeaderFooterRun>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterRun {
    pub text: RunText,
    pub font_name: Option<String>,
    pub font_style: Option<String>,
    pub size_pt: Option<f64>,
    pub bold: bool,
    pub italic: bool,
    pub underline: Underline,
    pub strikethrough: bool,
    pub superscript: bool,
    pub subscript: bool,
    pub color: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunText {
    Literal(String),
    PageNumber { offset: i64 },
    PageCount,
    Date,
    Time,
    FileName,
    FilePath,
    SheetName,
    Picture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Underline {
    None,
    Single,
    Double,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterSet {
    pub different_first: bool,
    pub different_odd_even: bool,
    pub odd: HeaderFooterRaw,
    pub even: Option<HeaderFooterRaw>,
    pub first: Option<HeaderFooterRaw>,
}

/// Raw header and footer text, including section codes.
#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterRaw {
    pub header: Option<String>,
    pub footer: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FieldContext {
    /// Printed page number including the configured starting number.
    pub page_number: u32,
    pub page_count: u32,
    pub date: String,
    pub time: String,
    pub file_name: String,
    pub file_path: String,
    pub sheet_name: String,
}

/// Margins in page points.
#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterMargins {
    pub left: f64,
    pub right: f64,
    pub header: f64,
    pub footer: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterFrames {
    pub header: HeaderFooterFrame,
    pub footer: HeaderFooterFrame,
    pub font_scale: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterFrame {
    pub left: HeaderFooterAnchor,
    pub center: HeaderFooterAnchor,
    pub right: HeaderFooterAnchor,
}

#[derive(Debug, Clone, PartialEq)]
pub struct HeaderFooterAnchor {
    pub x: f64,
    pub y: f64,
    pub align: Align,
    pub valign: TextValign,
}

/// Tokenizes left, center, and right sections, carrying style across fragments.
/// Unmarked text starts in the center. Empty sections have no lines.
pub fn section_lines(raw: &str) -> [Vec<HeaderFooterLine>; 3] {
    tokenize(raw, true)
}

/// Tokenizes a single section, carrying formatting across lines.
pub fn parse_header_footer_runs(raw_section: &str) -> Vec<HeaderFooterLine> {
    let [_, mut center, _] = tokenize(raw_section, false);
    if center.is_empty() {
        center.push(HeaderFooterLine { runs: Vec::new() });
    }
    center
}

fn tokenize(mut raw: &str, follow_sections: bool) -> [Vec<HeaderFooterLine>; 3] {
    let mut sections = std::array::from_fn(|_| Section::new());
    let mut section = 1;
    let mut literal = String::new();
    while !raw.is_empty() {
        let Some(token) = take_token(&mut raw) else {
            continue;
        };
        let current = &mut sections[section];
        match token {
            Token::Literal(text) => literal.push_str(text),
            Token::LineBreak => {
                current.flush_literal(&mut literal);
                current.end_line();
            }
            Token::Section(index) if follow_sections => {
                current.flush_literal(&mut literal);
                section = index;
            }
            Token::Section(_) => {}
            Token::Code(code) => {
                current.flush_literal(&mut literal);
                current.apply(code);
            }
        }
    }
    sections[section].flush_literal(&mut literal);
    sections.map(|mut section| {
        if !section.runs.is_empty() || !section.lines.is_empty() {
            section.end_line();
        }
        section.lines
    })
}

struct Section {
    lines: Vec<HeaderFooterLine>,
    runs: Vec<HeaderFooterRun>,
    style: HeaderFooterRun,
}

impl Section {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            runs: Vec::new(),
            style: HeaderFooterRun {
                text: RunText::Literal(String::new()),
                font_name: None,
                font_style: None,
                size_pt: None,
                bold: false,
                italic: false,
                underline: Underline::None,
                strikethrough: false,
                superscript: false,
                subscript: false,
                color: None,
            },
        }
    }

    fn end_line(&mut self) {
        self.lines.push(HeaderFooterLine {
            runs: std::mem::take(&mut self.runs),
        });
    }

    fn flush_literal(&mut self, literal: &mut String) {
        if !literal.is_empty() {
            self.push_run(RunText::Literal(std::mem::take(literal)));
        }
    }

    fn push_run(&mut self, text: RunText) {
        self.runs.push(HeaderFooterRun {
            text,
            ..self.style.clone()
        });
    }

    fn apply(&mut self, code: Code<'_>) {
        let style = &mut self.style;
        match code {
            Code::Field(text) => self.push_run(text),
            Code::Font(name, variant) => {
                if !matches!(name, "" | "-") {
                    style.font_name = Some(name.to_owned());
                }
                if !matches!(variant, "" | "-") {
                    style.font_style = Some(variant.to_owned());
                    match variant.to_ascii_lowercase().as_str() {
                        "regular" => (style.bold, style.italic) = (false, false),
                        "bold" => (style.bold, style.italic) = (true, false),
                        "italic" | "oblique" => (style.bold, style.italic) = (false, true),
                        "bold italic" | "bold oblique" => (style.bold, style.italic) = (true, true),
                        _ => {}
                    }
                }
            }
            Code::Size(size) => style.size_pt = Some(size),
            Code::Color(color) => style.color = Some(color.to_owned()),
            Code::Bold => style.bold = !style.bold,
            Code::Italic => style.italic = !style.italic,
            Code::Underline(underline) => {
                style.underline = if style.underline == underline {
                    Underline::None
                } else {
                    underline
                };
            }
            Code::Strikethrough => style.strikethrough = !style.strikethrough,
            Code::Superscript => {
                style.superscript = !style.superscript;
                style.subscript = false;
            }
            Code::Subscript => {
                style.subscript = !style.subscript;
                style.superscript = false;
            }
        }
    }
}

enum Token<'a> {
    Literal(&'a str),
    LineBreak,
    Section(usize),
    Code(Code<'a>),
}

enum Code<'a> {
    Field(RunText),
    Font(&'a str, &'a str),
    Size(f64),
    Color(&'a str),
    Bold,
    Italic,
    Underline(Underline),
    Strikethrough,
    Superscript,
    Subscript,
}

fn take_token<'a>(rest: &mut &'a str) -> Option<Token<'a>> {
    let input = *rest;
    let index = input.find(['&', '\r', '\n']).unwrap_or(input.len());
    if index != 0 {
        let (text, tail) = input.split_at(index);
        *rest = tail;
        return Some(Token::Literal(text));
    }
    let Some(suffix) = input.strip_prefix('&') else {
        *rest = input.strip_prefix("\r\n").unwrap_or(&input[1..]);
        return Some(Token::LineBreak);
    };
    let Some(code) = suffix.chars().next() else {
        *rest = "";
        return Some(Token::Literal("&"));
    };
    if matches!(code, '\r' | '\n') {
        *rest = suffix;
        return Some(Token::Literal("&"));
    }
    *rest = &suffix[code.len_utf8()..];
    let code = match code {
        '&' => return Some(Token::Literal("&")),
        'L' => return Some(Token::Section(0)),
        'C' => return Some(Token::Section(1)),
        'R' => return Some(Token::Section(2)),
        'P' => Code::Field(RunText::PageNumber {
            offset: take_page_offset(rest),
        }),
        'N' => Code::Field(RunText::PageCount),
        'D' => Code::Field(RunText::Date),
        'T' => Code::Field(RunText::Time),
        'F' => Code::Field(RunText::FileName),
        'Z' => Code::Field(RunText::FilePath),
        'A' => Code::Field(RunText::SheetName),
        'G' => Code::Field(RunText::Picture),
        '"' => {
            let Some((font, tail)) = rest.split_once('"') else {
                *rest = "";
                return None;
            };
            *rest = tail;
            let (name, variant) = font.split_once(',').unwrap_or((font, ""));
            Code::Font(name, variant)
        }
        '0'..='9' => {
            let count = suffix.bytes().take_while(u8::is_ascii_digit).count();
            let (digits, tail) = suffix.split_at(count);
            *rest = tail;
            let size = digits
                .parse::<u16>()
                .ok()
                .filter(|size| (1..=409).contains(size))?;
            Code::Size(f64::from(size))
        }
        'B' => Code::Bold,
        'I' => Code::Italic,
        'U' => Code::Underline(Underline::Single),
        'E' => Code::Underline(Underline::Double),
        'S' => Code::Strikethrough,
        'X' => Code::Superscript,
        'Y' => Code::Subscript,
        'K' => {
            let (color, tail) = rest.split_at_checked(6)?;
            if !is_color(color) {
                return None;
            }
            *rest = tail;
            Code::Color(color)
        }
        'O' | 'H' => return None,
        _ => return Some(Token::Literal(&input[..input.len() - rest.len()])),
    };
    Some(Token::Code(code))
}

fn is_color(color: &str) -> bool {
    color.bytes().all(|byte| byte.is_ascii_hexdigit())
        || matches!(
            color.as_bytes(),
            [
                b'0'..=b'9',
                b'0'..=b'9',
                b'+' | b'-',
                b'0'..=b'9',
                b'0'..=b'9',
                b'0'..=b'9'
            ]
        )
}

/// Takes a signed page offset; one outside `i64` stays in the text, as the parser shows it.
fn take_page_offset(rest: &mut &str) -> i64 {
    let Some(digits) = rest.strip_prefix(['+', '-']) else {
        return 0;
    };
    let count = digits.bytes().take_while(u8::is_ascii_digit).count();
    let (offset, tail) = rest.split_at(count + 1);
    match offset.parse() {
        Ok(offset) if count > 0 => {
            *rest = tail;
            offset
        }
        _ => 0,
    }
}

/// Selects the variant for a zero-based page index, or `None` for blank.
pub fn header_footer_for_page(hf: &HeaderFooterSet, page_index: usize) -> Option<&HeaderFooterRaw> {
    if page_index == 0 && hf.different_first {
        return hf.first.as_ref();
    }
    if page_index % 2 == 1 && hf.different_odd_even {
        return hf.even.as_ref();
    }
    Some(&hf.odd)
}

/// Resolves text fields, preserving lines, formatting, and picture markers.
pub fn resolve_fields(lines: &[HeaderFooterLine], ctx: &FieldContext) -> Vec<HeaderFooterLine> {
    let mut resolved = lines.to_vec();
    for run in resolved.iter_mut().flat_map(|line| &mut line.runs) {
        let text = match &run.text {
            RunText::Literal(_) | RunText::Picture => continue,
            RunText::PageNumber { offset } => {
                let page = i64::from(ctx.page_number);
                if let Some(number) = page.checked_add(*offset) {
                    number.to_string()
                } else {
                    (i128::from(page) + i128::from(*offset)).to_string()
                }
            }
            RunText::PageCount => ctx.page_count.to_string(),
            RunText::Date => ctx.date.clone(),
            RunText::Time => ctx.time.clone(),
            RunText::FileName => ctx.file_name.clone(),
            RunText::FilePath => ctx.file_path.clone(),
            RunText::SheetName => ctx.sheet_name.clone(),
        };
        run.text = RunText::Literal(text);
    }
    resolved
}

/// Places header top and footer bottom anchors in page points from the top left.
///
/// Our reading centers within the aligned margins or, when unaligned, on the page.
/// Unaligned edges use an assumed 36 pt inset.
pub fn place_header_footer(
    paper: (f64, f64),
    margins: &HeaderFooterMargins,
    page_scale: f64,
    scale_with_doc: bool,
    align_with_margins: bool,
) -> HeaderFooterFrames {
    let (width, height) = paper;
    let (left, center, right) = if align_with_margins {
        let right = width - margins.right;
        (margins.left, margins.left.midpoint(right), right)
    } else {
        (36.0, width / 2.0, width - 36.0)
    };
    let frame = |y, valign| {
        let anchor = |x, align| HeaderFooterAnchor {
            x,
            y,
            align,
            valign,
        };
        HeaderFooterFrame {
            left: anchor(left, Align::Left),
            center: anchor(center, Align::Center),
            right: anchor(right, Align::Right),
        }
    };
    HeaderFooterFrames {
        header: frame(margins.header, TextValign::Top),
        footer: frame(height - margins.footer, TextValign::Bottom),
        font_scale: if scale_with_doc { page_scale } else { 1.0 },
    }
}

