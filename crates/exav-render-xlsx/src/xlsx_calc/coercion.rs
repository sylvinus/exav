// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
use std::collections::HashSet;

use crate::xlsx_model::Workbook;
use crate::xlsx_model::numfmt::builtin_format_code;

#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct CurrencyCoercion {
    currencies: Vec<char>,
}

#[cfg(any())]
thread_local! {
    static EVIDENCE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl CurrencyCoercion {
    pub(crate) fn from_workbook(wb: &Workbook) -> Self {
        let mut used = std::collections::BTreeSet::from([0]);
        for sheet in &wb.sheets {
            used.extend(sheet.row_styles.values().copied());
            used.extend(sheet.col_style_runs().iter().map(|column| column.xf));
            used.extend(sheet.used_cell_styles());
        }
        let used: Vec<u32> = used.into_iter().collect();
        Self {
            currencies: wb
                .styles
                .currency_symbols_for(&used, || Self::scan(wb, &used).currencies),
        }
    }

    pub(crate) fn symbols(&self) -> &[char] {
        &self.currencies
    }

    fn scan(wb: &Workbook, used: &[u32]) -> Self {
        #[cfg(any())]
        EVIDENCE_SCANS.set(EVIDENCE_SCANS.get() + 1);
        let mut result = Self::default();
        let custom: HashSet<u16> = wb.styles.num_fmts.iter().map(|(id, _)| *id).collect();
        for (_, code) in &wb.styles.num_fmts {
            result.format_symbols(code);
        }
        for &index in used {
            if let Some(id) = wb
                .styles
                .cell_xfs
                .get(index as usize)
                .and_then(|xf| xf.num_fmt_id)
                && !custom.contains(&id)
                && let Some(code) = builtin_format_code(id)
            {
                result.format_symbols(code);
            }
        }
        result.currencies.sort_unstable();
        result
    }

    fn format_symbols(&mut self, code: &str) {
        let mut chars = code.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    for literal in chars.by_ref() {
                        if literal == '"' {
                            break;
                        }
                        self.currency_symbol(literal);
                    }
                }
                '[' => {
                    let body: String = chars.by_ref().take_while(|ch| *ch != ']').collect();
                    if let Some(currency) = body.strip_prefix('$') {
                        for literal in currency.split('-').next().unwrap_or("").chars() {
                            self.currency_symbol(literal);
                        }
                    }
                }
                '\\' => {
                    if let Some(literal) = chars.next() {
                        self.currency_symbol(literal);
                    }
                }
                '_' | '*' => {
                    chars.next();
                }
                _ => self.currency_symbol(ch),
            }
        }
    }

    fn currency_symbol(&mut self, ch: char) {
        if matches!(
            ch,
            '$' | '£' | '¥' | '¢' | '\u{20a0}'
                ..='\u{20c0}' | '৳' | '฿' | '៛' | '﷼' | '￥' | '＄' | '￡' | '￦'
        ) && !self.currencies.contains(&ch)
        {
            self.currencies.push(ch);
        }
    }

    pub(crate) fn currency_number(&self, raw: &str) -> Option<f64> {
        let raw = raw.trim();
        let (body, accounting) = match raw.strip_prefix('(') {
            Some(body) => (body.strip_suffix(')')?.trim(), true),
            None => (raw, false),
        };
        let (body, leading_sign) = sign(body);
        let (body, trailing_sign) = if let Some(symbol) = body.chars().next()
            && self.currencies.contains(&symbol)
        {
            sign(body[symbol.len_utf8()..].trim())
        } else {
            let symbol = body.chars().last()?;
            if !self.currencies.contains(&symbol) {
                return None;
            }
            (body[..body.len() - symbol.len_utf8()].trim(), None)
        };
        if (accounting && (leading_sign.is_some() || trailing_sign.is_some()))
            || (leading_sign.is_some() && trailing_sign.is_some())
        {
            return None;
        }
        // currency plus percent stays text until office evidence settles coercion
        let (integer, decimal) = body.split_once('.').unwrap_or((body, ""));
        if integer.is_empty()
            || !decimal.bytes().all(|ch| ch.is_ascii_digit())
            || (body.contains('.') && decimal.is_empty())
        {
            return None;
        }
        let mut groups = integer.split(',');
        let first = groups.next()?;
        if first.is_empty()
            || !first.bytes().all(|ch| ch.is_ascii_digit())
            || (integer.contains(',') && first.len() > 3)
            || groups.any(|group| group.len() != 3 || !group.bytes().all(|ch| ch.is_ascii_digit()))
        {
            return None;
        }
        let magnitude: f64 = body.replace(',', "").parse().ok()?;
        let sign = if accounting {
            -1.0
        } else {
            leading_sign.or(trailing_sign).unwrap_or(1.0)
        };
        magnitude.is_finite().then_some(sign * magnitude)
    }
}

fn sign(raw: &str) -> (&str, Option<f64>) {
    if let Some(body) = raw.strip_prefix('-') {
        (body, Some(-1.0))
    } else if let Some(body) = raw.strip_prefix('+') {
        (body, Some(1.0))
    } else {
        (raw, None)
    }
}

