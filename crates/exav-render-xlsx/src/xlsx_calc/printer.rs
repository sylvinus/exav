// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! ast -> formula text; printing a parsed formula and re-parsing it yields an
//! equivalent ast.

use crate::xlsx_calc::TableSpec;
use crate::xlsx_calc::functions::Func;
use crate::xlsx_calc::lexer::is_unquoted_sheet;
use crate::xlsx_calc::parser::{BinaryOp, Expr, UnaryOp};
use crate::xlsx_model::sheet_qualifier::sheet_token;

// mirrors the parser's precedence table so parens are emitted only where
// re-parsing would otherwise change the tree
fn binary_bp(op: &BinaryOp) -> u8 {
    match op {
        BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge => {
            1
        }
        BinaryOp::Concat => 2,
        BinaryOp::Add | BinaryOp::Sub => 3,
        BinaryOp::Mul | BinaryOp::Div => 4,
        BinaryOp::Pow => 5,
    }
}

fn binary_token(op: &BinaryOp) -> &'static str {
    match op {
        BinaryOp::Add => "+",
        BinaryOp::Sub => "-",
        BinaryOp::Mul => "*",
        BinaryOp::Div => "/",
        BinaryOp::Pow => "^",
        BinaryOp::Concat => "&",
        BinaryOp::Eq => "=",
        BinaryOp::Ne => "<>",
        BinaryOp::Lt => "<",
        BinaryOp::Le => "<=",
        BinaryOp::Gt => ">",
        BinaryOp::Ge => ">=",
    }
}

pub(crate) fn sheet_prefix(sheet: &Option<String>) -> String {
    sheet.as_deref().map_or_else(String::new, |name| {
        let has_r1c1_prefix = name.strip_prefix(['R', 'r']).is_some_and(|rest| {
            rest.trim_start_matches(|ch: char| ch.is_ascii_digit())
                .starts_with(['C', 'c'])
        });
        if has_r1c1_prefix {
            format!("'{}'!", name.replace('\'', "''"))
        } else {
            format!("{}!", sheet_token(name))
        }
    })
}

impl Expr {
    /// render the expression as formula text (without a leading `=`).
    pub fn to_formula(&self) -> String {
        self.print(0)
    }

    fn print(&self, parent_bp: u8) -> String {
        match self {
            Expr::Number(n) => n.to_string(),
            Expr::Text(t) => format!("\"{}\"", t.replace('"', "\"\"")),
            Expr::Literal(value) => literal(value),
            Expr::ArrayLiteral { cols, values } => array_literal(*cols, values),
            Expr::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
            Expr::Error(e) => e.as_str().to_string(),
            Expr::Ref { sheet, cell } => format!("{}{}", sheet_prefix(sheet), cell.to_a1()),
            Expr::Range { sheet, range } => {
                format!("{}{}", sheet_prefix(sheet), range.to_a1())
            }
            Expr::ColumnRange { sheet, range } => {
                format!("{}{}", sheet_prefix(sheet), range.to_a1())
            }
            Expr::RowRange { sheet, range } => {
                format!("{}{}", sheet_prefix(sheet), range.to_a1())
            }
            Expr::TableRef { table, spec } => format!("{table}{}", table_spec(spec)),
            Expr::Name { scope, name } => format!("{}{name}", sheet_prefix(scope)),
            Expr::Unary { op, expr } => {
                // 6 > every binary bp: unary minus binds tighter than all binary ops
                let inner = expr.print(6);
                match op {
                    UnaryOp::Neg => format!("-{inner}"),
                    UnaryOp::Plus => format!("+{inner}"),
                }
            }
            Expr::Percent(expr) => format!("{}%", expr.print(6)),
            // 7 > every other bp: `:` binds tighter than anything around it
            Expr::RangeJoin { start, end } => {
                let mut last = start.as_ref();
                while let Expr::RangeJoin { end, .. } = last {
                    last = end;
                }
                let separator = if matches!(last, Expr::Name { scope: None, name }
                    if is_unquoted_sheet(name))
                    && matches!(
                        end.as_ref(),
                        Expr::Ref { sheet: Some(_), .. }
                            | Expr::Range { sheet: Some(_), .. }
                            | Expr::ColumnRange { sheet: Some(_), .. }
                            | Expr::RowRange { sheet: Some(_), .. }
                    ) {
                    " : "
                } else {
                    ":"
                };
                let text = format!("{}{separator}{}", start.print(7), end.print(8));
                if parent_bp > 7 {
                    format!("({text})")
                } else {
                    text
                }
            }
            Expr::Binary { op, lhs, rhs } => {
                let bp = binary_bp(op);
                // left-associative: the right child needs parens at equal bp
                let s = format!("{}{}{}", lhs.print(bp), binary_token(op), rhs.print(bp + 1));
                if bp < parent_bp { format!("({s})") } else { s }
            }
            Expr::FuncCall {
                func: Some(Func::Union),
                args,
                ..
            } => {
                let inner: Vec<String> = args.iter().map(|a| a.print(0)).collect();
                format!("({})", inner.join(","))
            }
            Expr::FuncCall { name, args, .. } => {
                let inner: Vec<String> = args.iter().map(|a| a.print(0)).collect();
                format!("{}({})", name, inner.join(","))
            }
        }
    }
}

/// print the bracket body in the always-bracketed form, which re-parses to the
/// same spec whatever the source used.
fn table_spec(spec: &TableSpec) -> String {
    let mut items: Vec<String> = spec
        .bands
        .iter()
        .map(|band| format!("[{}]", band.keyword()))
        .collect();
    let columns: Vec<String> = spec
        .first_column
        .iter()
        .chain(spec.last_column.iter())
        .map(|name| format!("[{}]", escape_table_name(name)))
        .collect();
    let span = columns.join(":");
    if !span.is_empty() {
        items.push(span);
    }
    format!("[{}]", items.join(","))
}

fn escape_table_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '\'' | '[' | ']' | '#' | '@') {
            out.push('\'');
        }
        out.push(c);
    }
    out
}

/// print a spliced value the way the same literal would be written.
fn literal(value: &crate::xlsx_model::CellValue) -> String {
    match value {
        crate::xlsx_model::CellValue::Empty => "\"\"".to_string(),
        crate::xlsx_model::CellValue::Number { value } => crate::xlsx_calc::eval::exact_number_text(*value),
        crate::xlsx_model::CellValue::Text { value } => format!("\"{}\"", value.replace('"', "\"\"")),
        crate::xlsx_model::CellValue::Bool { value } => if *value { "TRUE" } else { "FALSE" }.to_string(),
        crate::xlsx_model::CellValue::Error { value } => value.as_str().to_string(),
    }
}

fn array_literal(cols: usize, values: &[Expr]) -> String {
    let rows: Vec<String> = values
        .chunks(cols.max(1))
        .map(|row| {
            row.iter()
                .map(|value| value.print(0))
                .collect::<Vec<_>>()
                .join(",")
        })
        .collect();
    format!("{{{}}}", rows.join(";"))
}

