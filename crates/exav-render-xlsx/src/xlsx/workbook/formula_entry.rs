// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! New formula text with a character XML 1.0 cannot carry, not even as a
//! character reference, would make a file Excel refuses to open. Inside a
//! text literal such a character is written as `CHAR(n)` instead, which keeps
//! the formula's value; anywhere else the text is refused.

use crate::xlsx_calc::lexer::{MAX_FORMULA_CHARS, TokKind, lex};

use crate::xlsx::{Error, Result};

fn storable(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\r') || (ch >= ' ' && ch != '\u{fffe}' && ch != '\u{ffff}')
}

fn refused(message: String) -> Error {
    Error::InvalidOperation(message)
}

/// `formula` with every text literal that holds a control character written
/// as a parenthesized concatenation, `"a␁b"` as `("a"&CHAR(1)&"b")`, or
/// `formula` itself when every character is one a file can store. Tab, line
/// feed and carriage return stay in the literal, since a file stores them as
/// character references.
pub(crate) fn storable_formula(formula: String) -> Result<String> {
    let Some(first) = formula.chars().find(|ch| !storable(*ch)) else {
        return Ok(formula);
    };
    let tokens = lex(&formula).map_err(|error| {
        refused(format!(
            "formula contains U+{:04X} and cannot be read ({error}), so it cannot be stored",
            first as u32
        ))
    })?;
    let mut out = String::with_capacity(formula.len() + 16);
    let mut copied = 0;
    let mut depth = 0usize;
    for token in &tokens {
        match &token.kind {
            TokKind::LBrace => depth += 1,
            TokKind::RBrace => depth = depth.saturating_sub(1),
            TokKind::Str(text) if text.chars().any(|ch| !storable(ch)) => {
                if depth > 0 {
                    let ch = text.chars().find(|ch| !storable(*ch)).unwrap_or(first);
                    return Err(refused(format!(
                        "formula contains U+{:04X} inside an array constant, which a workbook file cannot store",
                        ch as u32
                    )));
                }
                out.push_str(&formula[copied..token.start]);
                out.push_str(&concatenation(text)?);
                copied = token.end;
            }
            _ => {}
        }
    }
    out.push_str(&formula[copied..]);
    if let Some(ch) = out.chars().find(|ch| !storable(*ch)) {
        return Err(refused(format!(
            "formula contains U+{:04X} outside a text literal, which a workbook file cannot store",
            ch as u32
        )));
    }
    if out.chars().count() > MAX_FORMULA_CHARS {
        return Err(refused(format!(
            "formula with its control characters written as CHAR exceeds Excel's {MAX_FORMULA_CHARS}-character limit"
        )));
    }
    Ok(out)
}

/// The literal `text` as `("a"&CHAR(1)&"b")`, with no empty pieces.
fn concatenation(text: &str) -> Result<String> {
    let mut pieces = Vec::new();
    let mut run = String::new();
    for ch in text.chars() {
        if storable(ch) {
            run.push(ch);
            continue;
        }
        let code = ch as u32;
        if code == 0 || code > 0xff {
            return Err(refused(format!(
                "formula contains U+{code:04X}, which a workbook file cannot store and CHAR cannot produce"
            )));
        }
        if !run.is_empty() {
            pieces.push(format!(
                "\"{}\"",
                std::mem::take(&mut run).replace('"', "\"\"")
            ));
        }
        pieces.push(format!("CHAR({code})"));
    }
    if !run.is_empty() {
        pieces.push(format!("\"{}\"", run.replace('"', "\"\"")));
    }
    Ok(format!("({})", pieces.join("&")))
}

