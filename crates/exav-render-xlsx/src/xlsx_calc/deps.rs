// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! dependency extraction: the set of cells/ranges a formula reads.

use std::collections::HashSet;

use crate::xlsx_model::{CellRange, CellRef};

use crate::xlsx_calc::parser::{Expr, UnaryOp};
use crate::xlsx_calc::reference::offset_rect;

/// collect every reference a formula reads as `(sheet, range)` pairs;
/// `sheet` is `None` for unqualified refs. order-preserving, de-duplicated.
pub fn references(expr: &Expr) -> Vec<(Option<String>, CellRange)> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    walk(expr, &mut out, &mut seen);
    out
}

/// whether a formula reads another workbook through a sheet or name qualifier
/// that opens with a workbook index, as in `'[1]Other sheet'!C3`. the package
/// carries none of that workbook's cells, so its cached result stands.
pub fn reads_other_workbook(expr: &Expr) -> bool {
    match expr {
        Expr::Ref { sheet, .. }
        | Expr::Range { sheet, .. }
        | Expr::ColumnRange { sheet, .. }
        | Expr::RowRange { sheet, .. }
        | Expr::Name { scope: sheet, .. } => sheet.as_deref().is_some_and(names_other_workbook),
        Expr::ArrayLiteral { values: args, .. } | Expr::FuncCall { args, .. } => {
            args.iter().any(reads_other_workbook)
        }
        Expr::Unary { expr, .. } | Expr::Percent(expr) => reads_other_workbook(expr),
        Expr::Binary { lhs, rhs, .. } => reads_other_workbook(lhs) || reads_other_workbook(rhs),
        Expr::RangeJoin { start, end } => reads_other_workbook(start) || reads_other_workbook(end),
        Expr::Number(_)
        | Expr::Literal(_)
        | Expr::Text(_)
        | Expr::Bool(_)
        | Expr::Error(_)
        | Expr::TableRef { .. } => false,
    }
}

/// whether a sheet or name qualifier opens with a workbook index, as `[1]Data` does.
pub(crate) fn names_other_workbook(qualifier: &str) -> bool {
    qualifier
        .strip_prefix('[')
        .is_some_and(|rest| workbook_index_len(rest).is_some())
}

/// Whether an unreadable defined name may refer to another workbook.
pub(crate) fn mentions_workbook_index(source: &str) -> bool {
    source
        .split('[')
        .skip(1)
        .any(|rest| workbook_index_len(rest).is_some())
}

/// the digits of an index before its closing `]`.
fn workbook_index_len(rest: &str) -> Option<usize> {
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0 && rest.as_bytes().get(digits) == Some(&b']')).then_some(digits)
}

/// true when argument `index` is read for where it sits, not what it holds,
/// so it carries no data dependency: any reference under `ROW`/`COLUMN`/
/// `ROWS`/`COLUMNS`/`AREAS`, and `OFFSET`'s anchor.
pub fn positional_argument(name: &str, index: usize, arg: &Expr) -> bool {
    let positional = match name.to_ascii_uppercase().as_str() {
        "ROW" | "COLUMN" | "ROWS" | "COLUMNS" | "AREAS" => true,
        "OFFSET" => index == 0,
        _ => false,
    };
    positional
        && matches!(
            arg,
            Expr::Ref { .. }
                | Expr::Range { .. }
                | Expr::ColumnRange { .. }
                | Expr::RowRange { .. }
                | Expr::TableRef { .. }
                | Expr::Name { .. }
        )
}

fn walk(
    expr: &Expr,
    out: &mut Vec<(Option<String>, CellRange)>,
    seen: &mut HashSet<(Option<String>, CellRange)>,
) {
    match expr {
        Expr::Ref { sheet, cell } => {
            push_unique(
                out,
                seen,
                sheet.clone(),
                CellRange {
                    start: *cell,
                    end: *cell,
                },
            );
        }
        Expr::Range { sheet, range } => {
            push_unique(out, seen, sheet.clone(), *range);
        }
        Expr::ColumnRange { sheet, range } => {
            push_unique(out, seen, sheet.clone(), range.cell_range());
        }
        Expr::RowRange { sheet, range } => {
            push_unique(out, seen, sheet.clone(), range.cell_range());
        }
        Expr::Literal(_) => {}
        Expr::ArrayLiteral { values, .. } => {
            for value in values {
                walk(value, out, seen);
            }
        }
        Expr::RangeJoin { start, end } => {
            walk(start, out, seen);
            walk(end, out, seen);
            // the ends alone miss the cells the span sweeps between them
            if let Some((sheet, range)) = range_join_span(start, end) {
                push_unique(out, seen, sheet, range);
            }
        }
        Expr::Unary { expr, .. } | Expr::Percent(expr) => walk(expr, out, seen),
        Expr::Binary { lhs, rhs, .. } => {
            walk(lhs, out, seen);
            walk(rhs, out, seen);
        }
        Expr::FuncCall { name, args, .. } => {
            for (index, arg) in args.iter().enumerate() {
                if positional_argument(name, index, arg) {
                    continue;
                }
                walk(arg, out, seen);
            }
            if name.eq_ignore_ascii_case("OFFSET")
                && let Some(Some((sheet, range))) = offset_target(args)
            {
                push_unique(out, seen, sheet, range);
            }
        }
        Expr::Number(_)
        | Expr::Text(_)
        | Expr::Bool(_)
        | Expr::Error(_)
        | Expr::TableRef { .. }
        | Expr::Name { .. } => {}
    }
}

/// the rectangle `start:end` can never reach outside, read off the source
/// alone. `None` when an end is unknowable without evaluating, which makes
/// the formula volatile rather than under-reported.
pub(crate) fn range_join_span(start: &Expr, end: &Expr) -> Option<(Option<String>, CellRange)> {
    let (sheet, first) = endpoint_span(start)?;
    let (other, second) = endpoint_span(end)?;
    if sheet != other {
        return None;
    }
    Some((
        sheet,
        CellRange::new(
            CellRef::new(
                first.start.row.min(second.start.row),
                first.start.col.min(second.start.col),
            ),
            CellRef::new(
                first.end.row.max(second.end.row),
                first.end.col.max(second.end.col),
            ),
        ),
    ))
}

/// the widest rectangle one end of a join can land in. `INDEX` cannot leave
/// the area it indexes, so that area bounds it; a static `OFFSET` resolves
/// outright, and a dynamic one is unknowable.
fn endpoint_span(expr: &Expr) -> Option<(Option<String>, CellRange)> {
    match expr {
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("INDEX") => {
            endpoint_span(args.first()?)
        }
        Expr::FuncCall { name, args, .. } if name.eq_ignore_ascii_case("OFFSET") => {
            offset_target(args)?
        }
        Expr::RangeJoin { start, end } => range_join_span(start, end),
        other => anchor_range(other),
    }
}

/// what an OFFSET reads, without evaluating it. `None`: an argument is not a
/// literal, so the caller must treat the formula as volatile. `Some(None)`:
/// the literals resolve to #REF!.
pub(crate) fn offset_target(args: &[Expr]) -> Option<Option<(Option<String>, CellRange)>> {
    if args.len() < 3 || args.len() > 5 {
        return Some(None);
    }
    let (sheet, anchor) = anchor_range(&args[0])?;
    let rows = const_int(&args[1])?;
    let cols = const_int(&args[2])?;
    let height = match args.get(3) {
        Some(arg) => Some(const_int(arg)?),
        None => None,
    };
    let width = match args.get(4) {
        Some(arg) => Some(const_int(arg)?),
        None => None,
    };
    Some(offset_rect(anchor, rows, cols, height, width).map(|rect| (sheet, rect)))
}

fn anchor_range(expr: &Expr) -> Option<(Option<String>, CellRange)> {
    match expr {
        Expr::Ref { sheet, cell } => Some((
            sheet.clone(),
            CellRange {
                start: *cell,
                end: *cell,
            },
        )),
        Expr::Range { sheet, range } => {
            Some((sheet.clone(), CellRange::new(range.start, range.end)))
        }
        Expr::ColumnRange { sheet, range } => Some((sheet.clone(), range.cell_range())),
        Expr::RowRange { sheet, range } => Some((sheet.clone(), range.cell_range())),
        _ => None,
    }
}

fn const_int(expr: &Expr) -> Option<i64> {
    match expr {
        Expr::Number(n) if n.is_finite() => Some(n.trunc() as i64),
        Expr::Unary {
            op: UnaryOp::Neg,
            expr,
        } => const_int(expr).and_then(i64::checked_neg),
        Expr::Unary {
            op: UnaryOp::Plus,
            expr,
        } => const_int(expr),
        _ => None,
    }
}

fn push_unique(
    out: &mut Vec<(Option<String>, CellRange)>,
    seen: &mut HashSet<(Option<String>, CellRange)>,
    sheet: Option<String>,
    range: CellRange,
) {
    let range = CellRange::new(
        CellRef::new(range.start.row, range.start.col),
        CellRef::new(range.end.row, range.end.col),
    );
    let entry = (sheet, range);
    if seen.insert(entry.clone()) {
        out.push(entry);
    }
}

