// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! line breaking for wrapped cell text, shared by row autofit and the painters.
//! `packages/xlsx/src/render/wrap.ts` mirrors these rules.

use std::ops::Range;

use unicode_segmentation::UnicodeSegmentation;
use crate::xlsx_model::styles::Alignment;

use crate::xlsx_render::display_list::{TextValign, TextWrap};

#[cfg(any(any(), any()))]
thread_local! {
    static SPAN_BREAKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// whether an alignment wraps its text: wrapText without shrinkToFit, and
/// neither rotated nor stacked.
pub fn wraps(alignment: &Alignment) -> bool {
    alignment.wrap_text
        && !alignment.shrink_to_fit
        && crate::xlsx_render::resolve_text_rotation(alignment.text_rotation) == (None, false)
}

/// the lines a wrapped cell paints: `\n` (and `\r\n`) always break, then words
/// wrap greedily at spaces to `width`, and a word wider than `width` breaks
/// between grapheme clusters. Spaces where a line breaks belong to no line;
/// the text's last line keeps its trailing spaces, and a final line break
/// opens no empty line (Excel centres "a\nb\n" as two lines).
pub fn wrap_lines(text: &str, width: f32, mut measure: impl FnMut(&str) -> f32) -> Vec<&str> {
    let width = if width.is_nan() { f32::INFINITY } else { width };
    let text = text
        .strip_suffix('\n')
        .map_or(text, |rest| rest.strip_suffix('\r').unwrap_or(rest));
    let mut measure = |text: &str| {
        if exav_render_ooxml::shim::guard::work(1 + text.len() as u64 / 4) {
            measure(text)
        } else {
            0.0
        }
    };
    let mut lines = Vec::new();
    let mut paragraphs = text.split('\n').peekable();
    while let Some(paragraph) = paragraphs.next() {
        let paragraph = paragraph.strip_suffix('\r').unwrap_or(paragraph);
        let last = paragraphs.peek().is_none();
        wrap_paragraph(paragraph, width, &mut measure, &mut lines);
        if !last && let Some(line) = lines.last_mut() {
            *line = line.trim_end_matches(' ');
        }
    }
    lines
}

fn wrap_paragraph<'a>(
    text: &'a str,
    width: f32,
    measure: &mut impl FnMut(&str) -> f32,
    lines: &mut Vec<&'a str>,
) {
    if measure(text) <= width {
        lines.push(text);
        return;
    }
    let mut start = 0;
    let mut end = None;
    for (word_start, word_end) in words(text) {
        if let Some(line_end) = end {
            if measure(&text[start..word_end]) <= width {
                end = Some(word_end);
                continue;
            }
            lines.push(&text[start..line_end]);
            start = word_start;
        }
        end = Some(word_end);
        if measure(&text[start..word_end]) <= width {
            continue;
        }
        let ends: Vec<usize> = text[start..word_end]
            .grapheme_indices(true)
            .map(|(offset, grapheme)| start + offset + grapheme.len())
            .collect();
        let mut first = 0;
        while let Some(fits) = last_fitting(text, start, &ends, first, width, measure) {
            lines.push(&text[start..ends[fits]]);
            start = ends[fits];
            first = fits + 1;
        }
    }
    lines.push(&text[start..]);
}

/// the last of the graphemes ending at `ends[first..]` that still fits on a
/// line from `start`, or `None` when they all do; a line keeps at least one.
/// A run only widens as it grows, so doubling then bisecting finds the break
/// in logarithmically many measures.
fn last_fitting(
    text: &str,
    start: usize,
    ends: &[usize],
    first: usize,
    width: f32,
    measure: &mut impl FnMut(&str) -> f32,
) -> Option<usize> {
    let mut fits = first;
    let mut step = 1;
    let mut over = loop {
        let probe = (fits + step).min(ends.len() - 1);
        if probe == fits {
            return None;
        }
        if measure(&text[start..ends[probe]]) > width {
            break probe;
        }
        fits = probe;
        step *= 2;
    };
    while over - fits > 1 {
        let mid = fits + (over - fits) / 2;
        if measure(&text[start..ends[mid]]) > width {
            over = mid;
        } else {
            fits = mid;
        }
    }
    Some(fits)
}

/// the byte spans of the lines [`wrap_lines`] breaks `text` into, by the same
/// rules, with `measure` given the span of `text` to measure: the breaker of
/// text painted in runs, whose widths are sums over the runs a span reaches
/// into.
pub fn wrap_spans(
    text: &str,
    width: f32,
    mut measure: impl FnMut(Range<usize>) -> f32,
) -> Vec<Range<usize>> {
    #[cfg(any(any(), any()))]
    SPAN_BREAKS.set(SPAN_BREAKS.get() + 1);
    let width = if width.is_nan() { f32::INFINITY } else { width };
    let body = text
        .strip_suffix('\n')
        .map_or(text, |rest| rest.strip_suffix('\r').unwrap_or(rest));
    let mut measure = |span: Range<usize>| {
        if exav_render_ooxml::shim::guard::work(1 + span.len() as u64 / 4) {
            measure(span)
        } else {
            0.0
        }
    };
    let mut lines = Vec::new();
    let mut at = 0;
    let mut paragraphs = body.split('\n').peekable();
    while let Some(paragraph) = paragraphs.next() {
        let start = at;
        at += paragraph.len() + 1;
        let end = start + paragraph.strip_suffix('\r').unwrap_or(paragraph).len();
        let last = paragraphs.peek().is_none();
        wrap_span_paragraph(text, start..end, width, &mut measure, &mut lines);
        if !last && let Some(line) = lines.last_mut() {
            line.end = line.start + text[line.start..line.end].trim_end_matches(' ').len();
        }
    }
    lines
}

fn wrap_span_paragraph(
    text: &str,
    paragraph: Range<usize>,
    width: f32,
    measure: &mut impl FnMut(Range<usize>) -> f32,
    lines: &mut Vec<Range<usize>>,
) {
    if measure(paragraph.clone()) <= width {
        lines.push(paragraph);
        return;
    }
    let base = paragraph.start;
    let mut start = base;
    let mut end = None;
    for (word_start, word_end) in words(&text[paragraph.clone()]) {
        let (word_start, word_end) = (base + word_start, base + word_end);
        if let Some(line_end) = end {
            if measure(start..word_end) <= width {
                end = Some(word_end);
                continue;
            }
            lines.push(start..line_end);
            start = word_start;
        }
        end = Some(word_end);
        if measure(start..word_end) <= width {
            continue;
        }
        let ends: Vec<usize> = text[start..word_end]
            .grapheme_indices(true)
            .map(|(offset, grapheme)| start + offset + grapheme.len())
            .collect();
        let mut first = 0;
        while let Some(fits) = last_fitting_span(start, &ends, first, width, measure) {
            lines.push(start..ends[fits]);
            start = ends[fits];
            first = fits + 1;
        }
    }
    lines.push(start..paragraph.end);
}

/// [`last_fitting`] with `measure` given the span to measure.
fn last_fitting_span(
    start: usize,
    ends: &[usize],
    first: usize,
    width: f32,
    measure: &mut impl FnMut(Range<usize>) -> f32,
) -> Option<usize> {
    let mut fits = first;
    let mut step = 1;
    let mut over = loop {
        let probe = (fits + step).min(ends.len() - 1);
        if probe == fits {
            return None;
        }
        if measure(start..ends[probe]) > width {
            break probe;
        }
        fits = probe;
        step *= 2;
    };
    while over - fits > 1 {
        let mid = fits + (over - fits) / 2;
        if measure(start..ends[mid]) > width {
            over = mid;
        } else {
            fits = mid;
        }
    }
    Some(fits)
}

/// byte spans of the space-separated words in `text`.
fn words(text: &str) -> impl Iterator<Item = (usize, usize)> + '_ {
    text.split(' ')
        .scan(0, |at, word| {
            let start = *at;
            *at += word.len() + 1;
            Some((start, start + word.len()))
        })
        .filter(|(start, end)| end > start)
}

/// baseline of line `index` of `count` wrapped lines, from the single-line
/// baseline `y` the cell's vertical alignment already placed.
pub fn wrapped_line_y(y: f32, index: usize, count: usize, wrap: &TextWrap) -> f32 {
    let (index, last) = (index as f32, count.saturating_sub(1) as f32);
    y + wrap.line_height
        * match wrap.valign {
            TextValign::Top => index,
            TextValign::Center => index - last / 2.0,
            TextValign::Bottom => index - last,
        }
}

/// share of a line by which a wrapped line may pass the cell's height and
/// still count as fitting.
const FIT_TOLERANCE: f64 = 1e-4;

/// the most wrapped lines excel paints in a row or merged area `height` px
/// tall: those whose top half is inside it, to a ten-thousandth of a line, at
/// least one. `None` when the height or the arithmetic is not a number: every
/// line paints.
pub fn max_wrapped_lines(height: f32, line_height: f32, font_size_pt: f32) -> Option<u32> {
    if !height.is_finite() {
        return None;
    }
    let font = f64::from(font_size_pt) * crate::xlsx_render::geometry::PX_PER_PT;
    let room = (f64::from(height) - font / 2.0) / f64::from(line_height) + FIT_TOLERANCE;
    if room.is_nan() {
        return None;
    }
    Some(room.floor().clamp(0.0, f64::from(u32::MAX - 1)) as u32 + 1)
}

/// how many of `count` wrapped lines a painter paints: at most the wrap's
/// `max_lines`, every line without it.
pub fn wrapped_lines_kept(count: usize, wrap: &TextWrap) -> usize {
    wrap.max_lines.map_or(count, |max| {
        count.min(usize::try_from(max).unwrap_or(usize::MAX))
    })
}

/// lines a wrapped cell takes in a text box `width` px wide, measured with
/// [`estimate_text_width`]: what row autofit counts without a font engine.
pub fn estimated_line_count(text: &str, width: f32, size_pt: f64) -> usize {
    wrap_lines(text, width, |run| estimate_text_width(run, size_pt)).len()
}

/// advance width in px of `text` at `size_pt` in Excel's default face,
/// without kerning. The advances are Calibri's, which Carlito (the raster
/// backend's face) shares glyph for glyph; outside Latin-1, combining and
/// zero-width marks take none, wide East Asian forms a full em, and anything
/// else a digit's advance.
pub fn estimate_text_width(text: &str, size_pt: f64) -> f32 {
    let units = text.chars().map(advance_units).fold(0, u32::saturating_add);
    (f64::from(units) * size_pt * crate::xlsx_render::geometry::PX_PER_PT / UNITS_PER_EM) as f32
}

const UNITS_PER_EM: f64 = 2048.0;
const DIGIT_ADVANCE: u32 = 1038;

#[rustfmt::skip]
const ASCII_ADVANCES: [u16; 95] = [
    463, 667, 821, 1020, 1038, 1464, 1397, 452, 621, 621, 1020, 1020, 511, 627, 517, 791,
    1038, 1038, 1038, 1038, 1038, 1038, 1038, 1038, 1038, 1038, 548, 548, 1020, 1020, 1020, 949,
    1831, 1185, 1114, 1092, 1260, 1000, 941, 1292, 1276, 516, 653, 1064, 861, 1751, 1322, 1356,
    1058, 1378, 1112, 941, 998, 1314, 1162, 1822, 1063, 998, 959, 628, 791, 628, 1020, 1020,
    596, 981, 1076, 866, 1076, 1019, 625, 964, 1076, 470, 490, 931, 470, 1636, 1076, 1080,
    1076, 1076, 714, 801, 686, 1076, 925, 1464, 887, 927, 809, 644, 943, 644, 1020,
];

#[rustfmt::skip]
const LATIN1_ADVANCES: [u16; 96] = [
    463, 667, 1020, 1038, 1020, 1038, 1020, 1020, 804, 1709, 824, 1049, 1020, 0, 1038, 807,
    694, 1020, 688, 685, 598, 1126, 1200, 517, 629, 504, 865, 1049, 1303, 1375, 1383, 949,
    1185, 1185, 1185, 1185, 1185, 1185, 1563, 1092, 1000, 1000, 1000, 1000, 516, 516, 516, 516,
    1279, 1322, 1356, 1356, 1356, 1356, 1356, 1020, 1359, 1314, 1314, 1314, 1314, 998, 1058, 1080,
    981, 981, 981, 981, 981, 981, 1583, 866, 1019, 1019, 1019, 1019, 470, 470, 470, 470,
    1076, 1076, 1080, 1080, 1080, 1080, 1080, 1020, 1084, 1076, 1076, 1076, 1076, 927, 1076, 927,
];

fn advance_units(c: char) -> u32 {
    let code = c as u32;
    match code {
        0x20..=0x7e => u32::from(ASCII_ADVANCES[(code - 0x20) as usize]),
        0xa0..=0xff => u32::from(LATIN1_ADVANCES[(code - 0xa0) as usize]),
        0x00..=0x1f
        | 0x7f..=0x9f
        | 0x0300..=0x036f
        | 0x200b..=0x200f
        | 0xfe00..=0xfe0f
        | 0xfeff => 0,
        0x1100..=0x115f
        | 0x2e80..=0xa4cf
        | 0xac00..=0xd7a3
        | 0xf900..=0xfaff
        | 0xfe30..=0xfe4f
        | 0xff00..=0xff60
        | 0xffe0..=0xffe6
        | 0x1f300..=0x1faff
        | 0x20000..=0x3fffd => UNITS_PER_EM as u32,
        _ => DIGIT_ADVANCE,
    }
}

