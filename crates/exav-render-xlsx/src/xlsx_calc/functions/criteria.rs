// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! excel criteria strings shared by the *IF / *IFS family: optional comparison
//! operator prefix, numeric or case-insensitive text compare, `*`/`?`/`~` wildcards.

use std::collections::HashMap;

use crate::xlsx_model::{CellValue, ErrorValue};

use crate::xlsx_calc::eval::{Area, EvalContext, as_area, cmp_text, evaluate, used_height, used_width};
use crate::xlsx_calc::parser::Expr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

/// a parsed criterion ready to test cell values against.
#[derive(Debug, Clone)]
pub(crate) struct Criterion {
    op: Op,
    /// numeric target if the value parsed as a number.
    number: Option<f64>,
    /// the raw comparison text (lowercased), used for text comparisons.
    text: String,
    /// whether the text carries `*`/`?` wildcards (only meaningful for =/<>).
    wildcard: bool,
}

impl Criterion {
    /// build a criterion from an already-evaluated cell value.
    pub(crate) fn from_value(v: &CellValue, ctx: &EvalContext<'_>) -> Criterion {
        match v {
            CellValue::Number { value } => Criterion {
                op: Op::Eq,
                number: Some(*value),
                text: String::new(),
                wildcard: false,
            },
            CellValue::Bool { value } => {
                Criterion::parse(if *value { "TRUE" } else { "FALSE" }, ctx)
            }
            CellValue::Text { value } => Criterion::parse(value, ctx),
            // a criterion cell that is blank reads as the number 0, unlike a
            // `""` written into the formula, which asks for the blanks
            CellValue::Empty => Criterion {
                op: Op::Eq,
                number: Some(0.0),
                text: String::new(),
                wildcard: false,
            },
            _ => Criterion::parse("", ctx),
        }
    }

    /// parse a criteria string such as `">=5"`, `"<>x"`, `"5"`, `"a*"`.
    pub(crate) fn parse(raw: &str, ctx: &EvalContext<'_>) -> Criterion {
        let (op, rest) = split_op(raw);
        let number = ctx.parse_number(rest);
        let wildcard = has_wildcard(rest);
        Criterion {
            op,
            number,
            text: rest.to_lowercase(),
            wildcard,
        }
    }

    /// does a cell value satisfy this criterion?
    pub(crate) fn matches(&self, v: &CellValue, ctx: &EvalContext<'_>) -> bool {
        match self.op {
            Op::Eq => self.eq_matches(v, ctx),
            Op::Ne => !self.eq_matches(v, ctx),
            Op::Gt | Op::Ge | Op::Lt | Op::Le => self.ord_matches(v, ctx),
        }
    }

    fn eq_matches(&self, v: &CellValue, ctx: &EvalContext<'_>) -> bool {
        if let Some(target) = self.number {
            return cell_number(v, ctx).map(|n| n == target).unwrap_or(false);
        }
        if self.text.is_empty() {
            return matches!(v, CellValue::Empty);
        }
        let cell_text = cell_text_lower(v);
        if self.wildcard {
            // a wildcard describes text, so `*` counts text cells rather than
            // every cell in the range
            matches!(v, CellValue::Text { .. })
                && ctx.consume_cells(self.text.len() as u64 * cell_text.len() as u64 / 1_024)
                && wildcard_match(&self.text, &cell_text)
        } else {
            cell_text == self.text
        }
    }

    fn ord_matches(&self, v: &CellValue, ctx: &EvalContext<'_>) -> bool {
        use std::cmp::Ordering;
        let ord = if let Some(target) = self.number {
            match cell_number(v, ctx) {
                Some(n) => n.partial_cmp(&target),
                None => return false,
            }
        } else {
            // numeric cells never satisfy a text inequality in excel; a cell
            // holding the empty string is the smallest text there is, while a
            // blank one is not text at all
            match v {
                // the same collation the comparison operators and SORT use,
                // so `COUNTIF(r,"<x")` agrees with `=cell<"x"`
                CellValue::Text { value } => Some(cmp_text(value, &self.text)),
                CellValue::Empty if self.text.is_empty() => Some(Ordering::Equal),
                _ => return false,
            }
        };
        match ord {
            Some(o) => match self.op {
                Op::Gt => o == Ordering::Greater,
                Op::Ge => o != Ordering::Less,
                Op::Lt => o == Ordering::Less,
                Op::Le => o != Ordering::Greater,
                _ => unreachable!(),
            },
            None => false,
        }
    }
}

fn split_op(s: &str) -> (Op, &str) {
    if let Some(rest) = s.strip_prefix(">=") {
        (Op::Ge, rest)
    } else if let Some(rest) = s.strip_prefix("<=") {
        (Op::Le, rest)
    } else if let Some(rest) = s.strip_prefix("<>") {
        (Op::Ne, rest)
    } else if let Some(rest) = s.strip_prefix('>') {
        (Op::Gt, rest)
    } else if let Some(rest) = s.strip_prefix('<') {
        (Op::Lt, rest)
    } else if let Some(rest) = s.strip_prefix('=') {
        (Op::Eq, rest)
    } else {
        (Op::Eq, s)
    }
}

fn cell_number(v: &CellValue, ctx: &EvalContext<'_>) -> Option<f64> {
    match v {
        CellValue::Number { value } => Some(*value),
        CellValue::Bool { value } => Some(if *value { 1.0 } else { 0.0 }),
        CellValue::Text { value } => ctx.parse_number(value),
        _ => None,
    }
}

fn cell_text_lower(v: &CellValue) -> String {
    match v {
        CellValue::Text { value } => value.to_lowercase(),
        CellValue::Bool { value } => if *value { "true" } else { "false" }.to_string(),
        CellValue::Number { value } => crate::xlsx_calc::eval::format_number(*value),
        _ => String::new(),
    }
}

fn has_wildcard(s: &str) -> bool {
    s.contains(['*', '?']) || s.contains("~~")
}

/// match lowercased text with `*`, `?`, and tilde escapes.
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t): (Option<usize>, usize) = (None, 0);
    while ti < t.len() {
        let (ch, width) = match &p[pi..] {
            ['~', ch @ ('*' | '?' | '~'), ..] => (Some(*ch), 2),
            [ch, ..] => (Some(*ch), 1),
            [] => (None, 0),
        };
        if ch == Some('*') && width == 1 {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if ch == Some(t[ti]) || (ch == Some('?') && width == 1) {
            pi += width;
            ti += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&ch| ch == '*')
}

/// build a criterion from a criteria argument's evaluated value.
pub(crate) fn criterion_from_arg(arg: &Expr, ctx: &EvalContext<'_>) -> Criterion {
    Criterion::from_value(&evaluate(arg, ctx), ctx)
}

/// the criteria of a `...IFS` call, cut to the extent the data reaches.
pub(crate) struct Criteria {
    pub pairs: Vec<(Area, Criterion)>,
    /// the range the call aggregates, cut and aligned with the criteria.
    pub values: Option<Area>,
    /// cells each criteria range holds past the cut, all of them blank.
    pub unread: u64,
}

impl Criteria {
    /// how many of the unread blanks satisfy every criterion: all or none.
    pub(crate) fn unread_matches(&self, ctx: &EvalContext<'_>) -> u64 {
        if self
            .pairs
            .iter()
            .all(|(_, criterion)| criterion.matches(&CellValue::Empty, ctx))
        {
            self.unread
        } else {
            0
        }
    }
}

/// parse a `range, criteria, ...` tail into aligned (area, criterion) pairs,
/// with `values` aligned to them when given; `None` on an odd count, a
/// non-reference range, or a shape mismatch.
pub(crate) fn collect_pairs(
    specs: &[Expr],
    values: Option<&Expr>,
    ctx: &EvalContext<'_>,
) -> Option<Criteria> {
    if specs.is_empty() || !specs.len().is_multiple_of(2) {
        return None;
    }
    let mut areas = Vec::new();
    for chunk in specs.chunks(2) {
        areas.push(as_area(&chunk[0], ctx)?);
    }
    let first = areas[0];
    if areas
        .iter()
        .any(|area| (area.rows, area.cols) != (first.rows, first.cols))
    {
        return None;
    }
    let count = areas.len();
    if let Some(values) = values {
        areas.push(aligned(as_area(values, ctx)?, first.rows, first.cols)?);
    }
    bound_together(&mut areas, ctx);
    let values = values.map(|_| areas[count]);
    areas.truncate(count);
    let unread = first.unread(areas[0].cell_count().unwrap_or(0));
    let pairs = areas
        .into_iter()
        .zip(specs.chunks(2))
        .map(|(area, chunk)| (area, criterion_from_arg(&chunk[1], ctx)))
        .collect();
    Some(Criteria {
        pairs,
        values,
        unread,
    })
}

/// the range and value range of a `SUMIF`/`AVERAGEIF`, cut together. the value
/// range keeps its top-left and takes the range's shape, as excel resizes it.
pub(crate) fn single_pair(range: Area, values: Area, ctx: &EvalContext<'_>) -> (Area, Area) {
    let values = Area {
        rows: range.rows,
        cols: range.cols,
        ..values
    };
    let mut areas = [range, values];
    bound_together(&mut areas, ctx);
    (areas[0], areas[1])
}

/// cut whole-column and whole-row criteria to the data they cover, giving
/// every one of them the same extent so aligned ranges stay aligned.
pub(crate) fn bound_together(areas: &mut [Area], ctx: &EvalContext<'_>) {
    let full_height = |area: &Area| area.rows >= crate::xlsx_model::MAX_ROWS as usize;
    let full_width = |area: &Area| area.cols >= crate::xlsx_model::MAX_COLS as usize;
    let rows = areas
        .iter()
        .filter(|area| full_height(area))
        .map(|area| used_height(area, ctx))
        .max();
    let cols = areas
        .iter()
        .filter(|area| full_width(area))
        .map(|area| used_width(area, ctx))
        .max();
    for area in areas {
        if let Some(rows) = rows
            && full_height(area)
        {
            area.rows = rows;
        }
        if let Some(cols) = cols
            && full_width(area)
        {
            area.cols = cols;
        }
    }
}

/// `bound_together` over the arguments that are references.
pub(crate) fn cut_references(areas: &mut [Option<Area>], ctx: &EvalContext<'_>) {
    let mut cut: Vec<Area> = areas.iter().flatten().copied().collect();
    bound_together(&mut cut, ctx);
    for (area, cut) in areas.iter_mut().flatten().zip(cut) {
        *area = cut;
    }
}

/// the values a `...IF`/`...IFS` aggregates, cut to the criteria rectangle: a
/// whole-column range simply takes the criteria shape.
pub(crate) fn aligned(mut area: Area, rows: usize, cols: usize) -> Option<Area> {
    if area.rows >= crate::xlsx_model::MAX_ROWS as usize {
        area.rows = rows;
    }
    if area.cols >= crate::xlsx_model::MAX_COLS as usize {
        area.cols = cols;
    }
    (area.rows == rows && area.cols == cols).then_some(area)
}

/// How often each value occurs in one range, so `COUNTIF(range, x)` for many
/// `x` reads the range once.
#[derive(Debug, Default)]
pub struct CountTable {
    numbers: HashMap<u64, u64>,
    texts: HashMap<String, u64>,
}

impl CountTable {
    /// The table of `range`, or `None` when it is not a reference or reading
    /// it ran out of budget.
    pub fn build(range: &Expr, ctx: &EvalContext<'_>) -> Option<CountTable> {
        let area = as_area(range, ctx)?;
        let values = area.values_ref(ctx).ok()?;
        if ctx.exhausted() {
            return None;
        }
        let mut table = CountTable::default();
        for value in &values {
            let value = value.as_ref();
            if let Some(number) = cell_number(value, ctx) {
                *table.numbers.entry((number + 0.0).to_bits()).or_default() += 1;
            }
            if !matches!(value, CellValue::Number { .. }) {
                let text = cell_text_lower(value);
                if !text.is_empty() {
                    *table.texts.entry(text).or_default() += 1;
                }
            }
        }
        Some(table)
    }

    /// `COUNTIF(range, criterion)` when the criterion asks for one value;
    /// `None` for an operator, a wildcard, a blank, or text a number could
    /// print as.
    pub fn count(&self, criterion: &CellValue, ctx: &EvalContext<'_>) -> Option<u64> {
        let criterion = Criterion::from_value(criterion, ctx);
        if criterion.op != Op::Eq || criterion.wildcard {
            return None;
        }
        let numeric_text = criterion
            .text
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e'));
        let count = match criterion.number {
            Some(number) if number.is_finite() => self.numbers.get(&(number + 0.0).to_bits()),
            None if !numeric_text => self.texts.get(&criterion.text),
            _ => return None,
        };
        Some(count.copied().unwrap_or(0))
    }
}

/// flat row-major indices where every criterion matches its aligned cell.
pub(crate) fn matching_indices(
    pairs: &[(Area, Criterion)],
    ctx: &EvalContext<'_>,
) -> Result<Vec<usize>, ErrorValue> {
    let cols = match pairs.first() {
        Some((a, _)) => a.cols,
        None => return Ok(Vec::new()),
    };
    let count = pairs[0].0.cell_count().ok_or(ErrorValue::Num)?;
    let cols = u64::try_from(cols).map_err(|_| ErrorValue::Num)?;
    let mut matching = Vec::new();
    for index in 0..count {
        let row = usize::try_from(index / cols).map_err(|_| ErrorValue::Num)?;
        let col = usize::try_from(index % cols).map_err(|_| ErrorValue::Num)?;
        let mut matches = true;
        for (area, criterion) in pairs {
            if !criterion.matches(area.get_ref(ctx, row, col)?.as_ref(), ctx) {
                matches = false;
                break;
            }
        }
        if matches {
            matching.push(usize::try_from(index).map_err(|_| ErrorValue::Num)?);
        }
    }
    Ok(matching)
}

