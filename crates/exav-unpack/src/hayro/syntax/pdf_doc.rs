//! PDFDocEncoding (ISO 32000-2 annex D.3).

const AT_0X18: [char; 8] = [
    '\u{02D8}', '\u{02C7}', '\u{02C6}', '\u{02D9}', '\u{02DD}', '\u{02DB}', '\u{02DA}', '\u{02DC}',
];
const AT_0X80: [char; 31] = [
    '\u{2022}', '\u{2020}', '\u{2021}', '\u{2026}', '\u{2014}', '\u{2013}', '\u{0192}', '\u{2044}',
    '\u{2039}', '\u{203A}', '\u{2212}', '\u{2030}', '\u{201E}', '\u{201C}', '\u{201D}', '\u{2018}',
    '\u{2019}', '\u{201A}', '\u{2122}', '\u{FB01}', '\u{FB02}', '\u{0141}', '\u{0152}', '\u{0160}',
    '\u{0178}', '\u{017D}', '\u{0131}', '\u{0142}', '\u{0153}', '\u{0161}', '\u{017E}',
];

/// The character of a byte, a control character for those below 0x18 and
/// U+FFFD for the bytes that have none.
pub(crate) fn char_of(b: u8) -> char {
    match b {
        0x18..=0x1f => AT_0X18[usize::from(b - 0x18)],
        0x80..=0x9e => AT_0X80[usize::from(b - 0x80)],
        0xa0 => '\u{20AC}',
        0x7f | 0x9f | 0xad => '\u{FFFD}',
        _ => char::from(b),
    }
}

/// The byte of a character, `None` for a control character other than a tab or
/// an end of line, and for what the encoding does not have.
#[cfg(feature = "decrypt")]
pub(crate) fn byte_of(c: char) -> Option<u8> {
    if c == '\u{FFFD}' || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
        return None;
    }
    (0..=u8::MAX).find(|&b| char_of(b) == c)
}

#[cfg(all(test, feature = "decrypt"))]
mod tests {
    use super::{byte_of, char_of};

    #[test]
    fn a_byte_with_a_character_goes_both_ways() {
        for b in 0..=u8::MAX {
            let expected = match b {
                b'\t' | b'\n' | b'\r' => Some(b),
                0..=0x17 | 0x7f | 0x9f | 0xad => None,
                _ => Some(b),
            };
            assert_eq!(byte_of(char_of(b)), expected, "{b:#x}");
        }
        assert_eq!(byte_of('\u{20AC}'), Some(0xa0));
        assert_eq!(byte_of('\u{A0}'), None);
        assert_eq!(byte_of('\u{4E00}'), None);
    }
}
