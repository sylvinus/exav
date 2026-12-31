//! `ryu_js::Buffer`: a number as JavaScript's `Number.prototype.toString` writes
//! it. The shortest digits are `std`'s.

#![allow(dead_code)]

#[derive(Debug, Default)]
pub struct Buffer(String);

impl Buffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn format(&mut self, x: f64) -> &str {
        self.0 = js_number(x);
        &self.0
    }
}

fn js_number(x: f64) -> String {
    if x.is_nan() {
        return "NaN".into();
    }
    if x == 0.0 {
        return "0".into();
    }
    let sign = if x < 0.0 { "-" } else { "" };
    if x.is_infinite() {
        return format!("{sign}Infinity");
    }
    // "d.ddde±N": the digits, and `point`, the place of the decimal point in them.
    let mut scientific = format!("{:e}", x.abs());
    // Where two shortest forms are as near, JavaScript takes the even one:
    // rounding to that many digits does, `{:e}` alone does not.
    let precision = scientific.find('e').unwrap_or(0).saturating_sub(2);
    let nearest = format!("{:.precision$e}", x.abs());
    if nearest.parse() == Ok(x.abs()) {
        scientific = nearest;
    }
    let Some((mantissa, exponent)) = scientific.split_once('e') else {
        return scientific;
    };
    let digits = mantissa.replace('.', "");
    let len = digits.len() as i32;
    let point = exponent.parse::<i32>().map_or(0, |e| e + 1);
    let zeros = |n: i32| "0".repeat(n.max(0) as usize);
    if len <= point && point <= 21 {
        format!("{sign}{digits}{}", zeros(point - len))
    } else if 0 < point && point <= 21 {
        let (whole, fraction) = digits.split_at(point as usize);
        format!("{sign}{whole}.{fraction}")
    } else if -6 < point && point <= 0 {
        format!("{sign}0.{}{digits}", zeros(-point))
    } else {
        format!("{sign}{mantissa}e{:+}", point - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_numbers_as_javascript_does() {
        let cases: [(f64, &str); 15] = [
            // Halfway between ...312 and ...313.
            (170.898_712_158_203_12, "170.89871215820312"),
            (0.0, "0"),
            (-0.0, "0"),
            (-1.5, "-1.5"),
            (100.0, "100"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1.5e300, "1.5e+300"),
            (123.456, "123.456"),
            (0.000001, "0.000001"),
            (0.0000001, "1e-7"),
            (-1.25e-10, "-1.25e-10"),
            (5e-324, "5e-324"),
            (f64::NAN, "NaN"),
            (f64::NEG_INFINITY, "-Infinity"),
        ];
        let mut buffer = Buffer::new();
        for (value, text) in cases {
            assert_eq!(buffer.format(value), text, "{value:e}");
        }
    }
}
