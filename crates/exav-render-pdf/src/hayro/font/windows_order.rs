//! The characters behind the glyph numbers of common Windows fonts, for text
//! written as glyph numbers in a font the file does not hold.
//!
//! The numbers from 256 on, and those of Trebuchet MS, Arial Black and Calibri,
//! are those of pdf.js (`standard_fonts.js`, Apache-2.0).

use crate::hayro::font::generated::{glyph_names, symbol};
use skrifa::raw::tables::post::DEFAULT_GLYPH_NAMES;

/// First glyph, first character, how many follow in step.
type Run = (u16, u16, u8);

/// The character of glyph `glyph` in the font named `name`. `None` for a font
/// or a number that is not known.
pub(crate) fn character(name: &str, glyph: u32) -> Option<char> {
    const STANDARD: [&str; 12] = [
        "Arial",
        "CenturyGothic",
        "Courier",
        "GillSansMT",
        "Helvetica",
        "Impact",
        "LucidaConsole",
        "LucidaSans",
        "SegoeUISymbol",
        "Tahoma",
        "Times",
        "Verdana",
    ];
    let glyph = u16::try_from(glyph).ok()?;
    if is_simsun(name) {
        return simsun(glyph);
    }
    let name = name.replace([' ', '-', ',', '_'], "");
    if name.starts_with("Trebuchet") {
        return in_runs(&TREBUCHET, glyph).or_else(|| mac(glyph));
    }
    // Its order is its own: a number not in the table is not known.
    if name.starts_with("Calibri") {
        return in_runs(&CALIBRI, glyph);
    }
    if name.starts_with("Symbol") {
        let code = match glyph {
            3..=97 => glyph + 0x1d,
            98..=191 => glyph + 0x3f,
            _ => return None,
        };
        return symbol::get(code as u8).and_then(named);
    }
    if !STANDARD.iter().any(|known| name.starts_with(known)) {
        return None;
    }
    if name.starts_with("ArialBlack")
        && let Some(c) = in_runs(&ARIAL_BLACK, glyph)
    {
        return Some(c);
    }
    // The Macintosh order without its no-break space and its apple.
    match glyph {
        // The currency sign, or the euro in later versions.
        188 => None,
        ..172 => mac(glyph),
        172..209 => mac(glyph + 1),
        209..256 => mac(glyph + 2),
        _ => in_runs(&FURTHER, glyph),
    }
}

/// Whether `name` is SimSun, in any style. SimSun-ExtB and NSimSun are other
/// fonts, whose order is not established.
pub(crate) fn is_simsun(name: &str) -> bool {
    let name = name.replace([' ', '-', ',', '_'], "");
    matches!(
        name.strip_prefix("SimSun"),
        Some("" | "Bold" | "Italic" | "BoldItalic")
    )
}

/// ASCII and some Chinese punctuation of SimSun, the same in the subsets of
/// its versions 2.00 to 5.23 embedded in public PDF files (the test corpus of
/// pdf.js, SafeDocs CC-MAIN-2021).
fn simsun(glyph: u16) -> Option<char> {
    const PUNCTUATION: [(u16, char); 11] = [
        (256, '\u{201c}'),
        (257, '\u{201d}'),
        (451, '\u{3001}'),
        (452, '\u{3002}'),
        (457, '\u{300a}'),
        (458, '\u{300b}'),
        (708, '\u{ff08}'),
        (709, '\u{ff09}'),
        (712, '\u{ff0c}'),
        (726, '\u{ff1a}'),
        (727, '\u{ff1b}'),
    ];
    match glyph {
        3..=97 => char::from_u32(u32::from(glyph) + 29),
        _ => PUNCTUATION.iter().find(|p| p.0 == glyph).map(|p| p.1),
    }
}

fn mac(glyph: u16) -> Option<char> {
    DEFAULT_GLYPH_NAMES
        .get(usize::from(glyph))
        .copied()
        .and_then(named)
}

fn named(name: &str) -> Option<char> {
    glyph_names::get(name)?.chars().next()
}

fn in_runs(runs: &[Run], glyph: u16) -> Option<char> {
    let at = runs.partition_point(|run| run.0 <= glyph).checked_sub(1)?;
    let (first, c, count) = runs[at];
    let step = glyph - first;
    (step < u16::from(count))
        .then(|| char::from_u32(u32::from(c) + u32::from(step)))
        .flatten()
}

#[rustfmt::skip]
static FURTHER: [Run; 124] = [
    (258, 0x102, 1), (260, 0x104, 2), (265, 0x118, 4), (269, 0x139, 1), (275, 0x143, 2),
    (278, 0x148, 1), (283, 0x158, 4), (292, 0x16f, 1), (295, 0x179, 2), (298, 0x17c, 1),
    (305, 0x3c3, 2), (307, 0x3c6, 1), (308, 0x2017, 1), (309, 0x203c, 1), (310, 0x207f, 1),
    (311, 0x20a7, 1), (312, 0x2190, 2), (337, 0x2550, 1), (493, 0x40f, 2), (570, 0x410, 64),
    (672, 0x5d0, 27), (705, 0x5f4, 1), (706, 0x20aa, 1), (710, 0xfb20, 1), (711, 0xfb2a, 1),
    (759, 0x651, 1), (761, 0x6f0, 1), (763, 0x6f2, 1), (775, 0x674, 1), (777, 0x6e4, 1),
    (778, 0x6f4, 3), (782, 0x303, 1), (783, 0xfcd6, 1), (786, 0x20ab, 1), (788, 0x2154, 1),
    (790, 0x300, 2), (792, 0x300, 1), (795, 0x323, 1), (797, 0xfb50, 2), (799, 0xfb56, 4),
    (803, 0xfb6a, 3), (2424, 0x1e8d, 7), (2433, 0x1e02, 1), (2678, 0x1f6d, 2), (2830, 0x610, 1),
    (2838, 0x2ae, 1), (2840, 0x2ef, 1), (2842, 0x2f1, 3), (2846, 0x2f5, 1), (2856, 0x2ff, 1),
    (2857, 0x350, 2), (2862, 0x355, 3), (2865, 0x35d, 2), (2906, 0x1d24, 1), (2908, 0x1d26, 3),
    (2912, 0x1d2a, 3), (2916, 0x1d2e, 3), (2920, 0x1d32, 3), (2924, 0x1d36, 3), (2928, 0x1d3a, 3),
    (2932, 0x1d3e, 3), (2936, 0x1d42, 3), (2940, 0x1d46, 3), (2944, 0x1d4a, 1), (2946, 0x1d4c, 1),
    (2948, 0x1d4e, 1), (2950, 0x1d50, 3), (2954, 0x1d54, 3), (2958, 0x1d58, 3), (2962, 0x1d5c, 3),
    (2966, 0x1d60, 3), (2970, 0x1d64, 3), (2974, 0x1d68, 3), (2978, 0x601, 3), (2982, 0x60d, 1),
    (2983, 0x60f, 2), (2986, 0x612, 3), (2990, 0x657, 2), (2995, 0x6ef, 1), (2999, 0x6ff, 1),
    (3002, 0xfb22, 3), (3006, 0xfb26, 3), (3011, 0x76c, 1), (3014, 0x201f, 1), (3015, 0x2034, 1),
    (3017, 0x1d6c, 3), (3075, 0x1da6, 2), (3079, 0x1daa, 2), (3083, 0x1dae, 2), (3087, 0x1db2, 2),
    (3091, 0x1db6, 2), (3095, 0x1dba, 2), (3099, 0x1dbe, 2), (3103, 0x1dc2, 2), (3107, 0x2091, 2),
    (3116, 0x75c, 1), (3119, 0x75d, 1), (3120, 0x75d, 1), (3123, 0x75e, 1), (3124, 0x75e, 1),
    (3127, 0x75f, 1), (3128, 0x75f, 1), (3131, 0x760, 1), (3132, 0x760, 1), (3135, 0x761, 1),
    (3136, 0x761, 1), (3139, 0x762, 1), (3140, 0x762, 1), (3143, 0x763, 1), (3144, 0x763, 1),
    (3147, 0x764, 1), (3148, 0x764, 1),
    (3153, 0x244, 2), (3157, 0x248, 2), (3161, 0x24c, 2), (3165, 0x37b, 2), (3169, 0x4fa, 2),
    (3173, 0x4fe, 2), (3181, 0x1dc6, 2), (3282, 0x2e17, 1), (3316, 0x242, 1), (3379, 0xa721, 1),
    (3393, 0x487, 1), (3416, 0x20b9, 1),
];

#[rustfmt::skip]
static TREBUCHET: [Run; 43] = [
    (151, 0x3bc, 1), (159, 0x3a9, 1), (168, 0x394, 1), (189, 0x20ac, 1), (195, 0x2219, 1),
    (218, 0x2c9, 1), (236, 0xde, 1), (237, 0xfe, 1), (238, 0x2212, 1), (239, 0xb9, 1),
    (240, 0xb2, 2), (242, 0xbd, 1), (243, 0xbc, 1), (244, 0xbe, 1), (245, 0xb5, 1),
    (246, 0x2126, 1), (247, 0x2206, 1), (248, 0xfd, 1), (249, 0xd7, 1), (250, 0xad, 1),
    (253, 0x20a3, 1), (254, 0x11e, 2), (256, 0x130, 1), (257, 0x15e, 2), (259, 0x106, 2),
    (261, 0x10c, 2), (263, 0x111, 1), (264, 0xaf, 1), (266, 0xb7, 1), (267, 0x102, 4),
    (271, 0x10e, 3), (274, 0x118, 4), (278, 0x139, 2), (280, 0x13d, 4), (284, 0x143, 2),
    (286, 0x147, 2), (288, 0x150, 2), (290, 0x154, 2), (292, 0x158, 4), (296, 0x21a, 2),
    (298, 0x164, 2), (300, 0x16e, 4), (304, 0x179, 4),
];

static ARIAL_BLACK: [Run; 3] = [(227, 0x142, 1), (264, 0x105, 1), (291, 0x15a, 1)];

#[rustfmt::skip]
static CALIBRI: [Run; 89] = [
    (1, 0x20, 1), (4, 0x41, 1), (5, 0xc0, 2), (9, 0xc4, 1), (17, 0x42, 2), (21, 0x10c, 1), (24, 0x44, 1),
    (28, 0x45, 1), (29, 0xc8, 2), (32, 0x11a, 1), (38, 0x46, 2), (44, 0x48, 1), (47, 0x49, 1),
    (48, 0xcc, 2), (58, 0x4a, 1), (60, 0x4b, 1), (62, 0x4c, 1), (68, 0x4d, 2), (75, 0x4f, 1),
    (76, 0xd2, 1), (80, 0xd6, 1), (87, 0x50, 1), (89, 0x51, 2), (92, 0x158, 1), (94, 0x53, 1),
    (97, 0x160, 1), (100, 0x54, 1), (104, 0x55, 1), (109, 0xdc, 1), (115, 0x56, 2), (121, 0x58, 2),
    (124, 0xdd, 1), (127, 0x5a, 1), (129, 0x17d, 1), (258, 0x61, 1), (259, 0xe0, 2), (263, 0xe4, 1),
    (268, 0x105, 1), (271, 0x62, 2), (273, 0x107, 1), (275, 0x10d, 1), (282, 0x64, 1),
    (286, 0x65, 1), (287, 0xe8, 2), (290, 0x11b, 1), (295, 0x119, 1), (296, 0x66, 1),
    (336, 0x67, 1), (346, 0x68, 1), (349, 0x69, 1), (350, 0xec, 2), (361, 0x6a, 1), (364, 0x6b, 1),
    (367, 0x6c, 1), (371, 0x142, 1), (373, 0x6d, 2), (381, 0x6f, 1), (382, 0xf2, 2), (386, 0xf6, 1),
    (393, 0x70, 1), (395, 0x71, 2), (398, 0x159, 1), (400, 0x73, 1), (401, 0x15b, 1),
    (403, 0x161, 1), (410, 0x74, 1), (437, 0x75, 1), (442, 0xfc, 1), (448, 0x76, 2), (454, 0x78, 2),
    (457, 0xfd, 1), (460, 0x7a, 1), (462, 0x17e, 1), (463, 0x17c, 1), (853, 0x2c, 1), (855, 0x3a, 1),
    (856, 0x2e, 1), (876, 0x2f, 1), (878, 0x2d, 1), (882, 0x2d, 1), (894, 0x28, 2), (896, 0x5b, 1),
    (897, 0x5d, 1), (923, 0x40, 1), (940, 0xa3, 1), (1004, 0x30, 10), (1081, 0x25, 1),
    (1085, 0x2b, 1), (1086, 0x2d, 1),
];

#[cfg(test)]
mod tests {
    use super::{ARIAL_BLACK, CALIBRI, FURTHER, TREBUCHET, character};

    #[test]
    fn the_glyphs_of_windows_fonts() {
        let text = |name: &str, glyphs: &[u32]| -> String {
            glyphs
                .iter()
                .map(|g| character(name, *g).unwrap_or('?'))
                .collect()
        };
        // Both sides of each character the Macintosh order has and Arial has not.
        assert_eq!(text("Arial,Bold", &[3, 36, 97, 171, 172]), " A~…À");
        assert_eq!(text("Times New Roman", &[177, 178, 179, 208, 209]), "–—“ÔÒ");
        assert_eq!(text("ArialMT", &[188, 255, 256, 570, 633]), "?đ?Ая");
        assert_eq!(text("Arial-Black", &[227, 228]), "łŽ");
        assert_eq!(text("TrebuchetMS-Bold", &[36, 172, 189, 229]), "A\u{a0}€š");
        assert_eq!(text("Calibri", &[1, 4, 7, 1004, 1013, 371]), " A?09ł");
        assert_eq!(text("SymbolMT", &[3, 36, 97, 98, 120, 192]), " Α∼ϒ•?");
        assert_eq!(text("Foo", &[36]), "?");
        assert_eq!(text("Arial", &[0, 2, 65_536 + 36]), "???");
    }

    #[test]
    fn the_glyphs_of_simsun() {
        let glyphs = [3, 19, 36, 97, 452, 712, 2, 98, 1000];
        let text: String = glyphs
            .iter()
            .map(|&g| character("SimSun", g).unwrap_or('?'))
            .collect();
        assert_eq!(text, " 0A~\u{3002}\u{ff0c}???");
        assert_eq!(character("SimSun,Bold", 20), Some('1'));
        for other in ["NSimSun", "SimSun-ExtB", "SimHei", "MS Mincho"] {
            assert_eq!(character(other, 20), None, "{other}");
        }
    }

    #[test]
    fn the_runs_are_in_order_and_apart() {
        for runs in [&FURTHER[..], &TREBUCHET, &ARIAL_BLACK, &CALIBRI] {
            assert!(
                runs.windows(2)
                    .all(|w| w[0].0 + u16::from(w[0].2) <= w[1].0)
            );
        }
    }
}
