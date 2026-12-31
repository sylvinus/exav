//! The characters of Wingdings by code, for text in a Wingdings the file does
//! not hold. Its codes are its own, whatever encoding the file names.

/// Whether `name`, without a subset prefix, is Wingdings in any style, and not
/// Wingdings 2 or 3, which have other characters.
pub(crate) fn is(name: &str) -> bool {
    name.split([',', '-'])
        .next()
        .is_some_and(|family| family.eq_ignore_ascii_case("Wingdings"))
}

/// The character of `code`, or the nearest one that common fonts have.
pub(crate) fn character(code: u8) -> Option<char> {
    entry(code).map(|(c, _)| c)
}

/// The glyph of Zapf Dingbats that looks most like it.
pub(crate) fn dingbat(code: u8) -> Option<&'static str> {
    entry(code)
        .map(|(_, name)| name)
        .filter(|name| !name.is_empty())
}

fn entry(code: u8) -> Option<(char, &'static str)> {
    Some(match code {
        0x20 => (' ', "space"),
        0x21 => ('\u{270F}', "a16"),
        0x22 => ('\u{2702}', "a2"),
        0x23 => ('\u{2701}', "a1"),
        0x28 => ('\u{260E}', "a4"),
        0x29 => ('\u{2706}', "a5"),
        0x2A => ('\u{2709}', "a117"),
        0x36 => ('\u{231B}', ""),
        0x37 => ('\u{2328}', ""),
        0x3E => ('\u{2707}', "a119"),
        0x3F | 0x40 => ('\u{270D}', "a14"),
        0x41 => ('\u{270C}', "a13"),
        0x45 => ('\u{261C}', ""),
        0x46 => ('\u{261E}', "a12"),
        0x47 => ('\u{261D}', ""),
        0x48 => ('\u{261F}', ""),
        0x4A => ('\u{263A}', ""),
        0x4C => ('\u{2639}', ""),
        0x4E => ('\u{2620}', ""),
        0x4F => ('\u{2690}', ""),
        0x51 => ('\u{2708}', "a118"),
        0x52 => ('\u{263C}', ""),
        0x54 => ('\u{2744}', "a63"),
        0x56 => ('\u{271E}', "a7"),
        0x58 => ('\u{2720}', "a9"),
        0x59 => ('\u{2721}', "a10"),
        0x5A => ('\u{262A}', ""),
        0x5B => ('\u{262F}', ""),
        0x5D => ('\u{2638}', ""),
        // The signs of the zodiac.
        0x5E..=0x69 => (char::from_u32(0x2648 + u32::from(code - 0x5E))?, ""),
        0x6C => ('\u{25CF}', "a71"),
        0x6D => ('\u{274D}', "a72"),
        0x6E => ('\u{25A0}', "a73"),
        0x6F => ('\u{25A1}', "a74"),
        0x70 => ('\u{2750}', "a203"),
        0x71 => ('\u{2751}', "a75"),
        0x72 => ('\u{2752}', "a204"),
        0x73 | 0x74 | 0x77 => ('\u{2B27}', "a78"),
        0x75 => ('\u{25C6}', "a78"),
        0x76 => ('\u{2756}', "a79"),
        0x78 => ('\u{2327}', "a24"),
        0x7A => ('\u{2318}', ""),
        0x7D => ('\u{275D}', "a99"),
        0x7E => ('\u{275E}', "a100"),
        0x81..=0x8A => {
            const CIRCLED: [&str; 10] = [
                "a120", "a121", "a122", "a123", "a124", "a125", "a126", "a127", "a128", "a129",
            ];
            let n = code - 0x81;
            (
                char::from_u32(0x2460 + u32::from(n))?,
                CIRCLED[usize::from(n)],
            )
        }
        0x8C..=0x95 => {
            const CIRCLED: [&str; 10] = [
                "a130", "a131", "a132", "a133", "a134", "a135", "a136", "a137", "a138", "a139",
            ];
            let n = code - 0x8C;
            (
                char::from_u32(0x2776 + u32::from(n))?,
                CIRCLED[usize::from(n)],
            )
        }
        0x9E => ('\u{00B7}', ""),
        0x9F => ('\u{2022}', "a71"),
        0xA0 | 0xA7 => ('\u{25AA}', "a73"),
        0xA1 => ('\u{25CB}', "a72"),
        0xA8 => ('\u{2610}', "a74"),
        0xAA => ('\u{2726}', "a33"),
        0xAB => ('\u{2605}', "a35"),
        0xAC => ('\u{2736}', "a49"),
        0xAD => ('\u{2734}', "a47"),
        0xAE => ('\u{2739}', "a52"),
        0xAF => ('\u{2735}', "a48"),
        0xB5 => ('\u{272A}', "a37"),
        0xB6 => ('\u{2730}', "a43"),
        0xD8 => ('\u{27A2}', "a173"),
        0xDC => ('\u{27B2}', "a183"),
        0xDF | 0xE7 => ('\u{2190}', ""),
        0xE0 => ('\u{2192}', "a161"),
        0xE1 => ('\u{2191}', ""),
        0xE2 => ('\u{2193}', ""),
        0xE3 => ('\u{2196}', ""),
        0xE4 => ('\u{2197}', ""),
        0xE5 => ('\u{2199}', ""),
        0xE6 => ('\u{2198}', ""),
        0xE8 => ('\u{2794}', "a160"),
        0xEF => ('\u{21E6}', ""),
        0xF0 => ('\u{21E8}', ""),
        0xF1 => ('\u{21E7}', ""),
        0xF2 => ('\u{21E9}', ""),
        0xFB => ('\u{2718}', "a24"),
        0xFC => ('\u{2714}', "a20"),
        0xFD => ('\u{2612}', "a24"),
        0xFE => ('\u{2611}', "a20"),
        _ => return None,
    })
}
