//! The values of the limit options, as the exav commands write them: a count or
//! a size, `off`, and for some a value per format (`10000,ntfs=1000000`).
//! `off` reads as `0`.

use std::collections::BTreeMap;

use crate::{Format, FormatLimits, Limits};

/// A count, or `off`, which reads as `0`.
pub fn parse_count(s: &str) -> Result<u64, String> {
    if s.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    s.parse::<u64>()
        .map_err(|_| format!("expected a number or `off`, got `{s}`"))
}

/// A size in bytes with an optional K/M/G/T suffix (base 1024), or `off`, which
/// reads as `0`.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty size".to_string());
    }
    // `0` is the documented way to say "no limit" and matches clamscan, which a
    // migrated command line will already be using.
    if s.eq_ignore_ascii_case("off") {
        return Ok(0);
    }
    // Match on the last byte (not char) so a multibyte trailing character
    // can't cause a non-char-boundary slice panic.
    let (num, mult) = match s.as_bytes()[s.len() - 1] {
        b'K' | b'k' => (&s[..s.len() - 1], 1024u64),
        b'M' | b'm' => (&s[..s.len() - 1], 1024 * 1024),
        b'G' | b'g' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        b'T' | b't' => (&s[..s.len() - 1], 1024u64 * 1024 * 1024 * 1024),
        _ => (s, 1u64),
    };
    // `45MB` is the likeliest thing to be typed here and the likeliest to be
    // wrong, so the error says what is accepted.
    let base: u64 = num.trim().parse().map_err(|_| {
        format!(
            "invalid size `{s}`: give bytes, a K/M/G/T suffix as in `45M`, or `off`. \
             The suffixes are binary, so `45M` is 45 MiB. `MB`/`MiB` are not accepted."
        )
    })?;
    base.checked_mul(mult)
        .ok_or_else(|| format!("size overflow: {s}"))
}

/// A limit that single formats can have a value of their own for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PerFormat {
    pub general: Option<u64>,
    pub formats: BTreeMap<Format, u64>,
}

/// The limits that take a [`PerFormat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatSetting {
    /// [`Limits::max_members`].
    Members,
    /// [`Limits::max_buffer_bytes`].
    ObjectBytes,
    /// [`Limits::max_compression_ratio`].
    CompressionRatio,
}

/// What `0` (`off`) is to a limit that everything is over at zero.
fn no_limit_at_zero(n: u64) -> u64 {
    if n == 0 { u64::MAX } else { n }
}

impl PerFormat {
    /// Set `setting` of `limits` to these values: the general one if there is
    /// one, and each format's own. `0` is no limit.
    pub fn apply(&self, setting: FormatSetting, limits: &mut Limits) {
        if let Some(v) = self.general.map(no_limit_at_zero) {
            match setting {
                FormatSetting::Members => limits.max_members = v,
                FormatSetting::ObjectBytes => limits.max_buffer_bytes = v,
                FormatSetting::CompressionRatio => limits.max_compression_ratio = v,
            }
        }
        for (&format, &v) in &self.formats {
            let own: &mut FormatLimits = limits.per_format.entry(format).or_default();
            let v = Some(no_limit_at_zero(v));
            match setting {
                FormatSetting::Members => own.max_members = v,
                FormatSetting::ObjectBytes => own.max_buffer_bytes = v,
                FormatSetting::CompressionRatio => own.max_compression_ratio = v,
            }
        }
    }
}

fn per_format(s: &str, value: fn(&str) -> Result<u64, String>) -> Result<PerFormat, String> {
    let mut all = PerFormat::default();
    for item in s.split(',') {
        let Some((name, v)) = item.split_once('=') else {
            if all.general.replace(value(item)?).is_some() {
                return Err(format!("two general values in `{s}`"));
            }
            continue;
        };
        let name = name.trim();
        let format = Format::from_name(name).ok_or_else(|| match Format::read_as(name) {
            Some(f) => format!("`{name}` is read as {0}: give {0}={v}", f.name()),
            None => format!(
                "unknown format `{name}`; the names are {}",
                Format::ALL
                    .iter()
                    .filter(|f| Format::from_name(f.name()).is_some())
                    .map(|f| f.name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        })?;
        if all.formats.insert(format, value(v)?).is_some() {
            return Err(format!("`{name}` given twice"));
        }
    }
    Ok(all)
}

/// [`parse_count`], with values of single formats.
pub fn parse_count_per_format(s: &str) -> Result<PerFormat, String> {
    per_format(s, parse_count)
}

/// [`parse_size`], with values of single formats.
pub fn parse_size_per_format(s: &str) -> Result<PerFormat, String> {
    per_format(s, parse_size)
}
