//! Page labels (ISO 32000-2 12.4.2).

use super::{Bounds, Model, Read};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabelStyle {
    Decimal,
    UpperRoman,
    LowerRoman,
    UpperLetters,
    LowerLetters,
}

/// The labels of the pages from `first` to the next range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabelRange {
    pub first: usize,
    /// `None`: the prefix alone.
    pub style: Option<LabelStyle>,
    pub prefix: String,
    /// The number of the first page of the range.
    pub start: u64,
}

/// The page labels of a document, ranges by their first page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Labels {
    pub ranges: Vec<LabelRange>,
}

/// The largest number written as romans or letters; past it, as decimal. Both
/// grow with the number itself.
const MAX_SPELLED: u64 = 100_000;

impl Labels {
    /// The label of page `page`, from 0. A page before the first range has its
    /// number from 1.
    pub fn label(&self, page: usize) -> String {
        let at = self.ranges.partition_point(|r| r.first <= page);
        let Some(range) = at.checked_sub(1).map(|i| &self.ranges[i]) else {
            return (page + 1).to_string();
        };
        let n = range.start.saturating_add((page - range.first) as u64);
        let number = match range.style {
            None => String::new(),
            Some(LabelStyle::UpperRoman) if n <= MAX_SPELLED => roman(n),
            Some(LabelStyle::LowerRoman) if n <= MAX_SPELLED => roman(n).to_lowercase(),
            Some(LabelStyle::UpperLetters) if n <= MAX_SPELLED => letters(n, b'A'),
            Some(LabelStyle::LowerLetters) if n <= MAX_SPELLED => letters(n, b'a'),
            Some(_) => n.to_string(),
        };
        format!("{}{number}", range.prefix)
    }
}

fn roman(mut n: u64) -> String {
    const DIGITS: [(u64, &str); 13] = [
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ];
    let mut out = String::new();
    for (value, digit) in DIGITS {
        while n >= value {
            out.push_str(digit);
            n -= value;
        }
    }
    out
}

/// A to Z, then AA to ZZ, then AAA and on.
fn letters(n: u64, a: u8) -> String {
    let Some(n) = n.checked_sub(1) else {
        return String::new();
    };
    let letter = char::from(a + (n % 26) as u8);
    std::iter::repeat_n(letter, (n / 26 + 1) as usize).collect()
}

impl Model<'_> {
    /// `None`: the document has no labels.
    pub fn page_labels(&self, bounds: &Bounds) -> Read<Option<Labels>> {
        let mut walk = self.walk(bounds);
        let Some(root) = walk.dict(&self.catalog(), b"PageLabels") else {
            return walk.done(None);
        };
        let mut ranges = Vec::new();
        for (first, value) in walk.number_entries(root) {
            let Ok(first) = usize::try_from(first) else {
                continue;
            };
            let Some(dict) = walk.resolve(value).and_then(|o| o.into_dict()) else {
                continue;
            };
            let style = match walk.name(&dict, b"S").as_deref() {
                Some(b"D") => Some(LabelStyle::Decimal),
                Some(b"R") => Some(LabelStyle::UpperRoman),
                Some(b"r") => Some(LabelStyle::LowerRoman),
                Some(b"A") => Some(LabelStyle::UpperLetters),
                Some(b"a") => Some(LabelStyle::LowerLetters),
                _ => None,
            };
            ranges.push(LabelRange {
                first,
                style,
                prefix: walk.text(&dict, b"P").unwrap_or_default(),
                start: walk
                    .integer(&dict, b"St")
                    .and_then(|n| u64::try_from(n).ok())
                    .filter(|&n| n >= 1)
                    .unwrap_or(1),
            });
        }
        ranges.sort_by_key(|r| r.first);
        walk.done(Some(Labels { ranges }))
    }
}
