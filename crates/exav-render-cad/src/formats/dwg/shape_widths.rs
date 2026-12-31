//! Advance widths of AutoCAD's stock shape fonts, for printable ASCII.
//!
//! Only the widths: the glyphs drawn are the stroke font's, fitted to them.
//!
//! - `romans`, `romand`, `romant`, `complex` and `romanc` take the widths of
//!   the Hershey fonts they are drawn from (simplex, duplex, triplex and
//!   complex roman), in 21sts of the cap height. See NOTICE.
//! - `simplex` is measured from PDFs AutoCAD plotted, by the boxes it puts
//!   around shape text. Characters too rare in them take the `romans` width.

use super::font::ShapeFont;

#[rustfmt::skip]
const ROMANS: [u8; 95] = [
    16, 10, 16, 21, 20, 24, 26, 10, 14, 14, 16, 26, 10, 26, 10, 22,
    20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 10, 10, 24, 26, 24, 18,
    27, 18, 21, 21, 21, 19, 18, 21, 22, 8, 16, 21, 17, 24, 22, 22,
    21, 22, 21, 20, 16, 22, 18, 24, 20, 18, 20, 14, 14, 14, 16, 16,
    10, 19, 19, 18, 19, 18, 12, 19, 19, 8, 10, 17, 8, 30, 19, 19,
    19, 19, 13, 17, 12, 19, 16, 22, 17, 16, 17, 14, 8, 14, 24,
];

#[rustfmt::skip]
const ROMAND: [u8; 95] = [
    16, 11, 18, 21, 19, 24, 25, 11, 14, 14, 16, 25, 11, 25, 11, 23,
    20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 11, 11, 24, 25, 24, 19,
    27, 20, 20, 21, 21, 19, 18, 21, 22, 9, 17, 21, 17, 24, 22, 22,
    20, 22, 20, 20, 17, 22, 20, 26, 20, 19, 20, 14, 14, 14, 16, 16,
    11, 20, 20, 18, 20, 18, 14, 20, 20, 9, 9, 19, 9, 31, 20, 19,
    20, 20, 14, 17, 11, 20, 16, 24, 18, 16, 18, 14, 8, 14, 24,
];

// The source gives `J` no width; it has `romand`'s here.
#[rustfmt::skip]
const ROMANT: [u8; 95] = [
    16, 11, 18, 21, 20, 24, 26, 11, 14, 14, 16, 25, 11, 25, 11, 23,
    20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 11, 11, 24, 25, 24, 19,
    27, 20, 22, 21, 22, 21, 20, 23, 24, 12, 17, 22, 18, 26, 24, 22,
    22, 22, 22, 20, 20, 24, 20, 24, 20, 22, 20, 14, 14, 14, 16, 16,
    11, 20, 21, 19, 21, 19, 14, 19, 23, 12, 13, 22, 12, 34, 23, 20,
    21, 20, 17, 17, 15, 23, 18, 24, 20, 19, 18, 14, 8, 14, 24,
];

#[rustfmt::skip]
const COMPLEX: [u8; 95] = [
    16, 10, 18, 21, 20, 24, 25, 8, 14, 14, 16, 26, 8, 26, 8, 22,
    20, 20, 20, 20, 20, 20, 20, 20, 20, 20, 8, 8, 24, 26, 24, 18,
    27, 20, 22, 21, 22, 21, 20, 23, 24, 11, 15, 22, 18, 25, 23, 22,
    22, 22, 22, 20, 19, 24, 20, 24, 20, 21, 20, 14, 14, 14, 22, 20,
    12, 20, 21, 19, 21, 19, 13, 19, 22, 11, 11, 21, 11, 33, 22, 20,
    21, 20, 17, 17, 15, 22, 18, 24, 20, 19, 18, 14, 8, 14, 24,
];

/// Measured `simplex` advances, in thousandths of the cap height.
const SIMPLEX: [(char, u16); 50] = [
    (' ', 907),
    ('"', 748),
    ('&', 1281),
    ('\'', 478),
    ('(', 659),
    (')', 659),
    (',', 507),
    ('-', 1192),
    ('.', 446),
    ('/', 1007),
    ('0', 890),
    ('1', 724),
    ('2', 930),
    ('3', 944),
    ('4', 910),
    ('5', 895),
    ('6', 936),
    ('7', 926),
    ('8', 907),
    ('9', 932),
    (':', 536),
    ('A', 1047),
    ('B', 1031),
    ('C', 1028),
    ('D', 998),
    ('E', 903),
    ('F', 869),
    ('G', 1023),
    ('H', 1049),
    ('I', 389),
    ('J', 751),
    ('K', 969),
    ('L', 829),
    ('M', 1147),
    ('N', 1029),
    ('O', 1037),
    ('P', 993),
    ('R', 1001),
    ('S', 969),
    ('T', 858),
    ('U', 1072),
    ('V', 952),
    ('W', 1059),
    ('X', 975),
    ('Y', 895),
    ('[', 703),
    (']', 703),
    ('_', 1175),
    ('`', 364),
    // 28 boxes only, and close to the Hershey width.
    ('Q', 1066),
];

/// The advance of `c` in `font`, in cap heights. None for a font whose widths
/// are not known and for a character outside printable ASCII.
pub(super) fn advance(font: ShapeFont, c: char) -> Option<f64> {
    if !(' '..='~').contains(&c) {
        return None;
    }
    let table = match font {
        ShapeFont::Other => return None,
        ShapeFont::Simplex => {
            if let Some(&(_, w)) = SIMPLEX.iter().find(|(k, _)| *k == c) {
                return Some(f64::from(w) / 1000.0);
            }
            &ROMANS
        }
        ShapeFont::Romans => &ROMANS,
        ShapeFont::Romand => &ROMAND,
        ShapeFont::Romant => &ROMANT,
        ShapeFont::Complex => &COMPLEX,
    };
    Some(f64::from(table[c as usize - ' ' as usize]) / 21.0)
}
