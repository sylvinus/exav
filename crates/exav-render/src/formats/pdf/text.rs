//! The text of a page: runs of characters with their places, a search over them
//! and the boxes of a range.

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};

use exav_unpack::pdf::{LINE_GAP, SPACE_GAP};
use kurbo::{Affine, Point, Vec2};
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use crate::draw::{Gap, Layer};

/// Characters on one line with one direction and size, with no wide gap.
#[derive(Debug, Clone)]
pub struct Run {
    /// In logical order.
    pub text: String,
    /// From the run's own coordinates to the page's points: `x` along the
    /// baseline from the first glyph, `y` below it.
    pub at: Affine,
    /// The height of an em, in points.
    pub size: f32,
    /// How far the run reaches along its baseline.
    pub width: f32,
    pub vertical: bool,
    /// Written from right to left.
    pub rtl: bool,
    /// The last run of its line.
    pub eol: bool,
    /// A space goes between the run read before and this one, on one line.
    pub space: bool,
    /// In a layer that is off by default.
    pub hidden: bool,
    pub layer: Layer,
    /// The marked content the run is part of, for the structure tree.
    pub mcid: Option<i64>,
    /// Where each character of `text` starts and ends along the baseline.
    pub xs: Vec<[f32; 2]>,
}

impl Run {
    /// The corners of the characters `start..end`, in the page's points.
    pub fn quad(&self, start: usize, end: usize) -> Option<[Point; 4]> {
        let spans = self.xs.get(start..end)?;
        let x0 = spans.iter().map(|s| s[0].min(s[1])).reduce(f32::min)?;
        let x1 = spans.iter().map(|s| s[0].max(s[1])).reduce(f32::max)?;
        let size = f64::from(self.size);
        let (top, bottom) = if self.vertical {
            (-0.5 * size, 0.5 * size)
        } else {
            (-0.8 * size, 0.2 * size)
        };
        let (x0, x1) = (f64::from(x0), f64::from(x1));
        let corners = [(x0, top), (x1, top), (x1, bottom), (x0, bottom)];
        Some(corners.map(|(x, y)| self.at * Point::new(x, y)))
    }

    /// Where `p` is in the run's coordinates.
    fn local(&self, p: Point) -> Point {
        self.at.inverse() * p
    }
}

/// The text of one page.
#[derive(Debug, Clone, Default)]
pub struct PageText {
    /// As the content draws them.
    pub runs: Vec<Run>,
    /// Indices into `runs`, as they are read.
    pub order: Vec<u32>,
    /// What the text may lack.
    pub gaps: Vec<Gap>,
    /// Glyphs drawn whose characters the file does not tell, which are not in
    /// the runs.
    pub unmapped: u64,
}

/// What a search takes for the same.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FindOptions {
    pub ignore_case: bool,
    pub ignore_accents: bool,
    pub whole_word: bool,
}

/// Characters `start..end` of the run `run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub run: u32,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub spans: Vec<Span>,
    /// One quad a span.
    pub quads: Vec<[Point; 4]>,
}

/// A character of the text searched: where it comes from in the reading order,
/// none for a space between runs.
type Source = Option<(u32, u32)>;

struct Haystack {
    text: String,
    /// One entry a byte of `text`.
    from: Vec<Source>,
}

impl Haystack {
    fn push(&mut self, c: char, from: Source, options: FindOptions) {
        for folded in fold(c, options) {
            if folded == ' ' && self.text.ends_with(' ') {
                continue;
            }
            let start = self.text.len();
            self.text.push(folded);
            self.from
                .extend(std::iter::repeat_n(from, self.text.len() - start));
        }
    }
}

fn fold(c: char, options: FindOptions) -> impl Iterator<Item = char> {
    let c = match c {
        '\u{2010}' | '\u{2011}' => '-',
        c if c.is_whitespace() => ' ',
        c => c,
    };
    std::iter::once(c)
        .filter(|&c| c != '\u{AD}')
        .nfkd()
        .filter(move |&c| !(options.ignore_accents && is_combining_mark(c)))
        .flat_map(move |c| {
            let (lower, same) = if options.ignore_case {
                (Some(c.to_lowercase()), None)
            } else {
                (None, Some(c))
            };
            lower.into_iter().flatten().chain(same)
        })
}

/// Scripts written without spaces between words.
fn unspaced(c: char) -> bool {
    matches!(u32::from(c), 0x2E80..=0x9FFF | 0xF900..=0xFAFF | 0xFF00..=0xFF60 | 0x20000..=0x3FFFF)
}

impl PageText {
    /// The text in reading order, one line a line.
    pub fn plain(&self) -> String {
        let mut out = String::new();
        for &i in &self.order {
            let run = &self.runs[i as usize];
            if run.space {
                out.push(' ');
            }
            out.push_str(&run.text);
            if run.eol {
                out.push('\n');
            }
        }
        out
    }

    /// The matches of `query`, in reading order. A line end reads as a space,
    /// and a word cut by a hyphen there is found whole or with the hyphen.
    /// Text of hidden layers is not searched.
    pub fn find(&self, query: &str, options: FindOptions) -> Vec<Match> {
        let mut needle = Haystack {
            text: String::new(),
            from: Vec::new(),
        };
        for c in query.chars() {
            needle.push(c, None, options);
        }
        let needle = needle.text;
        if needle.trim().is_empty() {
            return Vec::new();
        }
        let mut found = Vec::new();
        for drop_hyphens in [true, false] {
            let hay = self.haystack(drop_hyphens, options);
            for (at, _) in hay.text.match_indices(&needle) {
                let end = at + needle.len();
                let before = hay.text[..at].chars().next_back();
                let after = hay.text[end..].chars().next();
                if after.is_some_and(is_combining_mark) {
                    continue;
                }
                let word = |c: char| c.is_alphanumeric() || is_combining_mark(c);
                if options.whole_word && (before.is_some_and(word) || after.is_some_and(word)) {
                    continue;
                }
                let mut spans: Vec<Span> = Vec::new();
                for &(order, ch) in hay.from[at..end].iter().flatten() {
                    let run = self.order[order as usize];
                    match spans.last_mut() {
                        Some(s) if s.run == run => {
                            s.start = s.start.min(ch);
                            s.end = s.end.max(ch + 1);
                        }
                        _ => spans.push(Span {
                            run,
                            start: ch,
                            end: ch + 1,
                        }),
                    }
                }
                let first = hay.from[at..end].iter().flatten().next().copied();
                if let Some(first) = first {
                    found.push((first, spans));
                }
            }
        }
        found.sort_by_key(|(first, spans)| (*first, spans.last().map(|s| (s.run, s.end))));
        found.dedup_by(|a, b| a.1 == b.1);
        found
            .into_iter()
            .map(|(_, spans)| {
                let quads = spans
                    .iter()
                    .filter_map(|s| {
                        self.runs[s.run as usize].quad(s.start as usize, s.end as usize)
                    })
                    .collect();
                Match { spans, quads }
            })
            .collect()
    }

    fn haystack(&self, drop_hyphens: bool, options: FindOptions) -> Haystack {
        let mut hay = Haystack {
            text: String::new(),
            from: Vec::new(),
        };
        let visible: Vec<(u32, &Run)> = self
            .order
            .iter()
            .enumerate()
            .map(|(at, &i)| (at as u32, &self.runs[i as usize]))
            .filter(|(_, run)| !run.hidden)
            .collect();
        // Set when the line before ended in the middle of a word.
        let mut joined = false;
        for (n, &(at, run)) in visible.iter().enumerate() {
            if n > 0 {
                let before = visible[n - 1].1;
                let last = before.text.chars().next_back();
                let first = run.text.chars().next();
                if before.eol {
                    if !joined && !(last.is_some_and(unspaced) && first.is_some_and(unspaced)) {
                        hay.push(' ', None, options);
                    }
                } else if run.space {
                    hay.push(' ', None, options);
                }
            }
            let mut chars = run.text.chars().enumerate().peekable();
            joined = false;
            while let Some((i, c)) = chars.next() {
                let hyphen = matches!(c, '-' | '\u{AD}' | '\u{2010}');
                if hyphen && run.eol && chars.peek().is_none() {
                    let letter = run
                        .text
                        .chars()
                        .rev()
                        .nth(1)
                        .is_some_and(char::is_alphabetic);
                    let goes_on = visible
                        .get(n + 1)
                        .and_then(|(_, next)| next.text.chars().next())
                        .is_some_and(char::is_lowercase);
                    if letter && goes_on {
                        joined = true;
                        if drop_hyphens {
                            continue;
                        }
                    }
                }
                hay.push(c, Some((at, i as u32)), options);
            }
        }
        hay
    }
}

/// A glyph as the page places it, in the page's points.
pub(super) struct Placed<'t> {
    pub text: &'t str,
    pub start: Point,
    pub end: Point,
    /// From the baseline up, an em long.
    pub up: Vec2,
    pub vertical: bool,
    pub layer: &'t Layer,
    pub mcid: Option<i64>,
}

/// Puts glyphs together into runs.
#[derive(Default)]
pub(super) struct Collector {
    runs: Vec<Run>,
    /// Glyphs by the cell of two points their origin is in, to count once what
    /// is drawn twice at one place.
    seen: HashMap<(i64, i64), Vec<(Point, String)>>,
    pub(super) unmapped: u64,
}

const CELL: f64 = 2.0;
/// How many glyphs one cell remembers.
const PER_CELL: usize = 8;

impl Collector {
    /// Returns the bytes now held for the glyph.
    pub(super) fn add(&mut self, glyph: Placed<'_>) -> usize {
        let size = glyph.up.hypot();
        if !size.is_finite() || size < 1e-3 || glyph.text.is_empty() {
            return 0;
        }
        let cell = |v: f64| (v / CELL).floor() as i64;
        let (cx, cy) = (cell(glyph.start.x), cell(glyph.start.y));
        let twice = (-1..=1).any(|dx| {
            (-1..=1).any(|dy| {
                let key = (cx.saturating_add(dx), cy.saturating_add(dy));
                self.seen.get(&key).is_some_and(|near| {
                    near.iter()
                        .any(|(p, text)| p.distance(glyph.start) < 0.1 * size && text == glyph.text)
                })
            })
        });
        if twice {
            return 0;
        }
        let near = self.seen.entry((cx, cy)).or_default();
        if near.len() < PER_CELL {
            near.push((glyph.start, glyph.text.to_string()));
        }

        let along = glyph.end - glyph.start;
        let advance = along.hypot();
        let u = if advance > 1e-6 {
            along / advance
        } else if glyph.vertical {
            -glyph.up / size
        } else {
            Vec2::new(-glyph.up.y, glyph.up.x) / size
        };
        let count = glyph.text.chars().count() as f64;
        let held = glyph.text.len() * 2 + count as usize * 8 + 48;

        let joins = self.runs.last().and_then(|run| {
            let [a, b, ..] = run.at.as_coeffs();
            let at = run.local(glyph.start);
            let em = f64::from(run.size);
            let gap = at.x - f64::from(run.width);
            (run.vertical == glyph.vertical
                && run.layer == *glyph.layer
                && run.mcid == glyph.mcid
                && (em - size).abs() < 0.1 * em
                && u.dot(Vec2::new(a, b)) > 0.999
                && at.y.abs() < 0.2 * em
                && (-0.3 * em..em).contains(&gap))
            .then_some((at.x, gap > SPACE_GAP * em))
        });
        let x = match joins {
            Some((x, space)) => {
                let run = self.runs.last_mut().expect("joined to the last run");
                if space && !run.text.ends_with(' ') && !glyph.text.starts_with(' ') {
                    run.text.push(' ');
                    run.xs.push([run.width, x as f32]);
                }
                x
            }
            None => {
                let mut v = Vec2::new(-u.y, u.x);
                if !glyph.vertical && v.dot(glyph.up) > 0.0 {
                    v = -v;
                }
                self.runs.push(Run {
                    text: String::new(),
                    at: Affine::new([u.x, u.y, v.x, v.y, glyph.start.x, glyph.start.y]),
                    size: size as f32,
                    width: 0.0,
                    vertical: glyph.vertical,
                    rtl: false,
                    eol: false,
                    space: false,
                    hidden: glyph.layer.hidden,
                    layer: glyph.layer.clone(),
                    mcid: glyph.mcid,
                    xs: Vec::new(),
                });
                0.0
            }
        };
        let run = self.runs.last_mut().expect("a run was made");
        for (i, c) in glyph.text.chars().enumerate() {
            let part = |i: usize| (x + advance * i as f64 / count) as f32;
            run.text.push(c);
            run.xs.push([part(i), part(i + 1)]);
        }
        run.width = run.width.max((x + advance) as f32);
        held
    }

    pub(super) fn finish(self, gaps: Vec<Gap>) -> PageText {
        let mut runs = self.runs;
        for run in &mut runs {
            run.rtl = is_rtl(&run.text);
            if run.rtl {
                reorder(run);
            }
        }
        // Lines as the content writes them; the runs of one line from its start.
        let mut order: Vec<u32> = Vec::with_capacity(runs.len());
        let mut lines: Vec<usize> = Vec::new();
        for i in 0..runs.len() {
            let start = lines.last().copied().unwrap_or(0);
            if i == 0 || !same_line(&runs[order[start] as usize], &runs[i]) {
                lines.push(i);
            }
            order.push(i as u32);
        }
        let mut ends = lines.clone();
        ends.push(runs.len());
        for line in ends.windows(2) {
            let first = order[line[0]] as usize;
            let rtl = order[line[0]..line[1]]
                .iter()
                .filter(|&&i| runs[i as usize].rtl)
                .count()
                * 2
                > line[1] - line[0];
            let x = |i: u32| runs[first].local(runs[i as usize].at * Point::ZERO).x;
            let mut sorted = order[line[0]..line[1]].to_vec();
            sorted.sort_by(|&a, &b| x(a).total_cmp(&x(b)));
            if rtl {
                sorted.reverse();
            }
            order[line[0]..line[1]].copy_from_slice(&sorted);
        }
        for line in ends.windows(2) {
            for n in line[0] + 1..line[1] {
                let (a, b) = (order[n - 1] as usize, order[n] as usize);
                let em = f64::from(runs[a].size.min(runs[b].size));
                let (left, right) = if runs[b].rtl { (b, a) } else { (a, b) };
                let gap =
                    runs[left].local(runs[right].at * Point::ZERO).x - f64::from(runs[left].width);
                runs[b].space = gap > SPACE_GAP * em
                    && !runs[a].text.ends_with(' ')
                    && !runs[b].text.starts_with(' ');
            }
            if line[1] > line[0] {
                runs[order[line[1] - 1] as usize].eol = true;
            }
        }
        PageText {
            runs,
            order,
            gaps,
            unmapped: self.unmapped,
        }
    }
}

fn same_line(first: &Run, next: &Run) -> bool {
    let [a, b, ..] = first.at.as_coeffs();
    let [c, d, ..] = next.at.as_coeffs();
    let em = f64::from(first.size.max(next.size));
    a * c + b * d > 0.999
        && first.vertical == next.vertical
        && first.local(next.at * Point::ZERO).y.abs() <= LINE_GAP * em
}

fn rtl_char(c: char) -> bool {
    matches!(u32::from(c), 0x590..=0x8FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF)
}

fn is_rtl(text: &str) -> bool {
    let rtl = text.chars().filter(|&c| rtl_char(c)).count();
    let ltr = text
        .chars()
        .filter(|&c| c.is_alphabetic() && !rtl_char(c))
        .count();
    rtl > ltr
}

/// Right to left text is drawn from left to right: it is turned round, numbers
/// and left to right words keeping their order.
fn reorder(run: &mut Run) {
    let mut chars: Vec<(char, [f32; 2])> = run.text.chars().zip(run.xs.drain(..)).collect();
    chars.reverse();
    let ltr = |c: char| c.is_alphanumeric() && !rtl_char(c);
    let mut kept = HashSet::new();
    for i in 0..chars.len() {
        if !ltr(chars[i].0) || kept.contains(&i) {
            continue;
        }
        let mut end = i + 1;
        while end < chars.len()
            && (ltr(chars[end].0)
                || (matches!(chars[end].0, '.' | ',' | ':' | '/')
                    && chars.get(end + 1).is_some_and(|c| ltr(c.0))))
        {
            end += 1;
        }
        chars[i..end].reverse();
        kept.extend(i..end);
    }
    run.text = chars.iter().map(|c| c.0).collect();
    run.xs = chars.iter().map(|c| c.1).collect();
}
