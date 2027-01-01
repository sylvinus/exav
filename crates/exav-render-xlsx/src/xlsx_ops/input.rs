// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! turning raw editor input into a `CellState`, classified the way excel does:
//! leading `=` is a formula, leading `'` forces text, numbers/booleans coerce.

use crate::xlsx_calc::parser::parse_formula_for_cell;
use crate::xlsx_calc::{EvalContext, reads_other_workbook};
use crate::xlsx_model::{CellProvider, CellValue, DateSystem, FormatCode, SheetId};

use crate::xlsx_ops::op::CellState;

/// the classification of a raw editor string, before it becomes a `CellState`.
#[derive(Debug, Clone, PartialEq)]
pub enum ParsedInput {
    /// empty input — clears the cell back to default.
    Clear,
    /// a formula, carrying the text with the leading `=` stripped.
    Formula(String),
    /// literal text (either forced with a leading `'`, or a plain string).
    Text(String),
    Number(f64),
    Bool(bool),
}

/// classify a raw editor string the way excel does on cell entry.
pub fn parse_input(input: &str) -> ParsedInput {
    parse_input_with_context(input, FormatCode::Builtin(0), DateSystem::V1900, None).0
}

/// Classify input and suggest a built-in format for a General cell.
pub fn parse_input_with_context(
    input: &str,
    format: FormatCode<'_>,
    date_system: DateSystem,
    now_serial: Option<f64>,
) -> (ParsedInput, Option<u16>) {
    if !input.is_empty() && matches!(format, FormatCode::Builtin(49) | FormatCode::Custom("@")) {
        return (
            ParsedInput::Text(input.strip_prefix('\'').unwrap_or(input).into()),
            None,
        );
    }
    let parsed = parse_literal(input);
    if !matches!(parsed, ParsedInput::Text(_)) || input.starts_with('\'') {
        return (parsed, None);
    }
    let trimmed = input.trim();
    let coerced = parse_accounting_negative(trimmed).or_else(|| {
        parse_typed_number(trimmed)
            .or_else(|| parse_timestamp(trimmed, day_first(&format), date_system, now_serial))
            .map(|(value, id)| (value, Some(id)))
    });
    let general = match format {
        FormatCode::Builtin(id) => id == 0,
        FormatCode::Custom(code) => code.eq_ignore_ascii_case("general"),
    };
    match coerced {
        Some((value, id)) => (ParsedInput::Number(value), id.filter(|_| general)),
        None => (parsed, None),
    }
}

fn parse_accounting_negative(input: &str) -> Option<(f64, Option<u16>)> {
    let body = input.strip_prefix('(')?.strip_suffix(')')?.trim();
    if body.starts_with(['+', '-']) {
        return None;
    }
    if let Some(value) = parse_number(body) {
        return Some((-value, None));
    }
    parse_typed_number(body).map(|(value, id)| (-value, Some(id)))
}

fn parse_literal(input: &str) -> ParsedInput {
    if input.is_empty() {
        return ParsedInput::Clear;
    }
    if let Some(rest) = input.strip_prefix('=') {
        return ParsedInput::Formula(rest.to_string());
    }
    if let Some(rest) = input.strip_prefix('\'') {
        return ParsedInput::Text(rest.to_string());
    }
    if input.eq_ignore_ascii_case("true") {
        return ParsedInput::Bool(true);
    }
    if input.eq_ignore_ascii_case("false") {
        return ParsedInput::Bool(false);
    }
    if let Some(n) = parse_number(input) {
        return ParsedInput::Number(n);
    }
    ParsedInput::Text(input.to_string())
}

fn day_first(format: &FormatCode<'_>) -> bool {
    let code = match format {
        FormatCode::Builtin(id) => crate::xlsx_model::numfmt::builtin_format_code(*id).unwrap_or(""),
        FormatCode::Custom(code) => code,
    };
    let mut quoted = false;
    let mut bracketed = false;
    let mut escaped = false;
    let mut first = None;
    let mut has_day = false;
    let mut has_month = false;
    for ch in code.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if matches!(ch, '\\' | '_' | '*') && !quoted {
            escaped = true;
            continue;
        }
        match ch {
            '"' => quoted = !quoted,
            '[' if !quoted => bracketed = true,
            ']' if !quoted => bracketed = false,
            ';' if !quoted && !bracketed => break,
            _ if !quoted && !bracketed => match ch.to_ascii_lowercase() {
                'd' => {
                    has_day = true;
                    first.get_or_insert('d');
                }
                'm' => {
                    has_month = true;
                    first.get_or_insert('m');
                }
                _ => {}
            },
            _ => {}
        }
    }
    has_day && has_month && first == Some('d')
}

fn parse_grouped_number(input: &str) -> Option<f64> {
    let unsigned = input.strip_prefix(['+', '-']).unwrap_or(input);
    let (whole, fraction) = unsigned
        .split_once('.')
        .map_or((unsigned, None), |(a, b)| (a, Some(b)));
    if let Some(fraction) = fraction
        && (fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let mut groups = whole.split(',');
    let first = groups.next()?;
    if first.is_empty() || first.len() > 3 || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut count = 0;
    for group in groups {
        if group.len() != 3 || !group.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    parse_number(&input.replace(',', ""))
}

fn parse_typed_number(input: &str) -> Option<(f64, u16)> {
    if let Some(body) = input.strip_suffix('%') {
        let value = parse_number(body).or_else(|| parse_grouped_number(body))? / 100.0;
        return Some((value, if body.contains('.') { 10 } else { 9 }));
    }
    let currency = input
        .strip_prefix('$')
        .map(str::to_owned)
        .or_else(|| input.strip_prefix("-$").map(|body| format!("-{body}")));
    if let Some(body) = currency {
        return parse_number(&body)
            .or_else(|| parse_grouped_number(&body))
            .map(|value| (value, 7));
    }
    parse_grouped_number(input).map(|value| (value, if input.contains('.') { 4 } else { 3 }))
}

fn parse_timestamp(
    input: &str,
    day_first: bool,
    date_system: DateSystem,
    now_serial: Option<f64>,
) -> Option<(f64, u16)> {
    let (date, time) = if let Some(colon) = input.find(':') {
        let start = input[..colon]
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
            .map_or(0, |(index, ch)| index + ch.len_utf8());
        (input[..start].trim(), Some(&input[start..]))
    } else {
        (input, None)
    };
    let clock = match time {
        Some(time) => Some(parse_time(time)?),
        None => None,
    };
    if date.is_empty() {
        return clock;
    }
    let fields: Vec<_> = date
        .split(['/', '-', '.', ',', ' '])
        .filter(|s| !s.is_empty())
        .collect();
    if !(2..=3).contains(&fields.len())
        || !date
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '/' | '-' | '.' | ',' | ' '))
        || (fields.len() == 2 && !date.contains('/'))
        || (date.contains(',') && !date.bytes().any(|b| b.is_ascii_alphabetic()))
        || (date.contains('.') && (!day_first || fields.last().is_none_or(|year| year.len() != 4)))
    {
        return None;
    }
    let serial =
        crate::xlsx_calc::functions::datetime::parse_entry_date(date, day_first, date_system, now_serial)?;
    Some(match clock {
        Some((fraction, _)) => (serial + fraction, 22),
        None => (serial, 14),
    })
}

fn parse_time(input: &str) -> Option<(f64, u16)> {
    let upper = input.to_ascii_uppercase();
    let am_pm = upper.ends_with("AM") || upper.ends_with("PM");
    let body = if am_pm {
        input[..input.len() - 2].trim_end()
    } else {
        input
    };
    let parts: Vec<_> = body.split(':').collect();
    if !(2..=3).contains(&parts.len())
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hour: u32 = parts[0].parse().ok()?;
    let minute: u32 = parts[1].parse().ok()?;
    let second: u32 = parts.get(2).map_or(Some(0), |p| p.parse().ok())?;
    if minute >= 60
        || second >= 60
        || (!am_pm && hour >= 24)
        || (am_pm && !(1..=12).contains(&hour))
    {
        return None;
    }
    let hour = if am_pm {
        hour % 12 + if upper.ends_with("PM") { 12 } else { 0 }
    } else {
        hour
    };
    let value = f64::from(hour * 3600 + minute * 60 + second) / 86400.0;
    let id = match (am_pm, parts.len() == 3) {
        (false, false) => 20,
        (false, true) => 21,
        (true, false) => 18,
        (true, true) => 19,
    };
    Some((value, id))
}

/// parse a bare numeric literal; rejects the `inf`/`nan` tokens that
/// `f64::from_str` would accept, so those fall through to text.
fn parse_number(input: &str) -> Option<f64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let n: f64 = trimmed.parse().ok()?;
    n.is_finite().then_some(n)
}

/// build the `CellState` for a raw editor string, evaluating formulas
/// immediately against `provider`; unparseable formulas degrade to raw text.
pub fn cell_state_for_input(input: &str, provider: &dyn CellProvider, sheet: SheetId) -> CellState {
    match parse_input(input) {
        ParsedInput::Clear => CellState::default(),
        ParsedInput::Number(value) => CellState {
            value: CellValue::Number { value },
            ..Default::default()
        },
        ParsedInput::Bool(value) => CellState {
            value: CellValue::Bool { value },
            ..Default::default()
        },
        ParsedInput::Text(value) => CellState {
            value: CellValue::Text { value },
            ..Default::default()
        },
        ParsedInput::Formula(text) => match parse_formula_for_cell(&text, provider, sheet) {
            Ok(expr) if reads_other_workbook(&expr) => CellState {
                formula: Some(text),
                ..Default::default()
            },
            Ok(expr) => {
                let ctx = EvalContext::new(provider, sheet);
                let value = crate::xlsx_calc::evaluate_entered_formula(&expr, &ctx, &text);
                CellState {
                    value: if ctx.read_other_workbook() {
                        CellValue::Empty
                    } else {
                        value
                    },
                    formula: Some(text),
                    ..Default::default()
                }
            }
            Err(_) if is_formula_source(&text) => CellState {
                formula: Some(text),
                ..Default::default()
            },
            Err(_) => CellState {
                value: CellValue::Text {
                    value: input.to_string(),
                },
                ..Default::default()
            },
        },
    }
}

/// build the `CellState` without evaluating: formula text is stored with an
/// `Empty` value for the dependency graph's recalc to fill in afterwards.
pub fn cell_state_for_input_no_eval(input: &str) -> CellState {
    cell_state_from_parsed(input, parse_input(input))
}

pub fn cell_state_from_parsed(input: &str, parsed: ParsedInput) -> CellState {
    match parsed {
        ParsedInput::Clear => CellState::default(),
        ParsedInput::Number(value) => CellState {
            value: CellValue::Number { value },
            ..Default::default()
        },
        ParsedInput::Bool(value) => CellState {
            value: CellValue::Bool { value },
            ..Default::default()
        },
        ParsedInput::Text(value) => CellState {
            value: CellValue::Text { value },
            ..Default::default()
        },
        ParsedInput::Formula(text) if is_formula_source(&text) => CellState {
            value: CellValue::Empty,
            formula: Some(text),
            ..Default::default()
        },
        ParsedInput::Formula(_) => CellState {
            value: CellValue::Text {
                value: input.to_string(),
            },
            ..Default::default()
        },
    }
}

/// whether `source`, a formula without its leading `=`, is one a cell can store:
/// including formulas with indexed external references.
pub fn is_formula_source(source: &str) -> bool {
    crate::xlsx_calc::parser::is_formula_source(source)
}

