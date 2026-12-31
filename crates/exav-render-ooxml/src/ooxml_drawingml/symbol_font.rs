// From BetterOffice 0.7.1 (Apache-2.0), changed by exav (paths, removed items): see exav-render-ooxml's UPSTREAM.md.
//! Legacy symbol faces — Symbol, Wingdings, Wingdings 2, Wingdings 3 and
//! Webdings — address glyphs by font position through a `(3, 0)` private-use cmap at
//! `U+F020..=U+F0FF`, or by the raw byte. The character a file stores for one
//! of them is a slot number, not the character to draw, so a host without the
//! face draws a Latin letter or a tofu box.
//!
//! These tables name the nearest Unicode character our bundled faces cover, so
//! a bullet drawn through a symbol face still reads as the shape it is. Each
//! slot's shape comes from the face's own glyph name (`square2`, `trianglert`)
//! and its size from the ink width of that glyph, matched against the ink width
//! of the candidates in Liberation Sans at the same em.
//!
//! Symbol uses the Adobe Symbol Encoding to Unicode table published by the
//! Unicode Consortium (`adobe-symbol.txt`, kept verbatim with its notice).
//! Its Corporate Use targets (bracket pieces, serif and sans-serif ©®™) are
//! private-use characters no face covers, so those slots count as unmapped.

use std::sync::OnceLock;

/// A symbol face that addresses glyphs by font position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymbolFont {
    Symbol,
    Wingdings,
    Wingdings2,
    Wingdings3,
    Webdings,
}

/// Stands in for a slot with no covered equivalent: still a bullet, where the
/// face's own character would be an unrelated letter or a missing glyph.
const UNKNOWN_SLOT: char = '\u{2022}';

impl SymbolFont {
    pub fn named(typeface: &str) -> Option<Self> {
        match typeface.trim().to_ascii_lowercase().as_str() {
            "symbol" => Some(Self::Symbol),
            "wingdings" => Some(Self::Wingdings),
            "wingdings 2" => Some(Self::Wingdings2),
            "wingdings 3" => Some(Self::Wingdings3),
            "webdings" => Some(Self::Webdings),
            _ => None,
        }
    }

    fn slots(self) -> &'static [(u8, char)] {
        match self {
            Self::Symbol => adobe_symbol(),
            Self::Wingdings => &WINGDINGS,
            Self::Wingdings2 => &WINGDINGS_2,
            Self::Wingdings3 => &WINGDINGS_3,
            Self::Webdings => &WEBDINGS,
        }
    }

    /// The character to draw in place of `character`, or `None` when it is not
    /// a font position at all and so already means itself.
    pub fn substitute(self, character: char) -> Option<char> {
        symbol_slot(character)?;
        Some(self.shape(character).unwrap_or(UNKNOWN_SLOT))
    }

    /// The covered character for the slot `character` addresses, or `None`
    /// when it is not a slot this face's table names.
    pub fn shape(self, character: char) -> Option<char> {
        let slot = symbol_slot(character)?;
        self.slots()
            .iter()
            .find(|(position, _)| *position == slot)
            .map(|(_, replacement)| *replacement)
    }

    /// Run text as this face draws it: every slot the table names replaced by
    /// its covered character. A slot the table does not name stays as stored,
    /// so distinct symbols never collapse into one stand-in, and is counted.
    /// `None` when `text` addresses no slot. Every replacement is one BMP code
    /// unit, like the slot it replaces, so UTF-16 offsets into `text` hold.
    pub fn display_text(self, text: &str) -> Option<SymbolText> {
        if !text
            .chars()
            .any(|character| symbol_slot(character).is_some())
        {
            return None;
        }
        let mut unmapped = 0;
        let text = text
            .chars()
            .map(|character| match symbol_slot(character) {
                None => character,
                Some(_) => self.shape(character).unwrap_or_else(|| {
                    unmapped += 1;
                    character
                }),
            })
            .collect();
        Some(SymbolText { text, unmapped })
    }
}

/// Text a symbol face draws, with the number of slots its table does not name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SymbolText {
    pub text: String,
    pub unmapped: usize,
}

const ADOBE_SYMBOL: &str = include_str!("adobe-symbol.txt");

/// The Adobe table's non-private-use targets by Symbol slot. A slot the table
/// lists twice (space, Delta, Omega, mu, fraction) keeps its first entry.
fn adobe_symbol() -> &'static [(u8, char)] {
    static TABLE: OnceLock<Vec<(u8, char)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table: Vec<(u8, char)> = Vec::new();
        for line in ADOBE_SYMBOL.lines().filter(|line| !line.starts_with('#')) {
            let mut fields = line.split('\t');
            let (Some(unicode), Some(slot)) = (fields.next(), fields.next()) else {
                continue;
            };
            let (Ok(unicode), Ok(slot)) = (
                u32::from_str_radix(unicode, 16),
                u8::from_str_radix(slot, 16),
            ) else {
                continue;
            };
            let Some(character) = char::from_u32(unicode) else {
                continue;
            };
            if (0xE000..=0xF8FF).contains(&unicode)
                || table.iter().any(|(position, _)| *position == slot)
            {
                continue;
            }
            table.push((slot, character));
        }
        table
    })
}

/// The font position `character` addresses. `0x20` is the faces' own space, so
/// it stays a space rather than becoming a bullet.
fn symbol_slot(character: char) -> Option<u8> {
    match character as u32 {
        slot @ 0x21..=0xFF => Some(slot as u8),
        slot @ 0xF021..=0xF0FF => Some((slot - 0xF000) as u8),
        _ => None,
    }
}

const WINGDINGS: [(u8, char); 20] = [
    (0x6C, '●'), // circle6
    (0x6D, '○'), // circleshadowdwn
    (0x6E, '■'), // square6
    (0x6F, '□'), // box3
    (0x70, '□'), // box4
    (0x71, '□'), // boxshadowdwn
    (0x72, '□'), // boxshadowup
    (0x73, '♦'), // lozenge4
    (0x74, '♦'), // lozenge6
    (0x75, '♦'), // rhombus6
    (0x77, '♦'), // rhombus4
    (0x9E, '•'), // circle2
    (0x9F, '•'), // circle4
    (0xA0, '▪'), // square2
    (0xA6, '○'), // circleshadowup
    (0xA7, '▪'), // square4
    (0xA8, '□'), // box2
    (0xD7, '◄'), // head2left
    (0xD8, '►'), // head2right
    (0xD9, '▲'), // head2up
];

const WINGDINGS_2: [(u8, char); 21] = [
    (0x95, '•'), // circle1
    (0x96, '•'), // circle3
    (0x97, '●'), // circle5
    (0x98, '●'), // circle7
    (0x9F, '▪'), // square1
    (0xA0, '▪'), // square3
    (0xA1, '■'), // square5
    (0xA2, '■'), // square7
    (0xA3, '□'), // box1
    (0xA4, '□'), // box5
    (0xA5, '□'), // box6
    (0xA6, '□'), // box7
    (0xAB, '♦'), // rhombus1
    (0xAC, '♦'), // rhombus2
    (0xAD, '♦'), // rhombus3
    (0xAE, '♦'), // rhombus5
    (0xB4, '♦'), // lozenge1
    (0xB5, '♦'), // lozenge2
    (0xB6, '♦'), // lozenge3
    (0xB7, '♦'), // lozenge5
    (0xB8, '◊'), // lozengeopen
];

const WINGDINGS_3: [(u8, char); 19] = [
    (0x70, '▲'), // triangleup
    (0x71, '▼'), // triangledwn
    (0x72, '▲'), // triangleopenup
    (0x73, '▼'), // triangleopendwn
    (0x74, '◄'), // triangleleft
    (0x75, '►'), // trianglert
    (0x76, '◄'), // triangleopenleft
    (0x77, '►'), // triangleopenrt
    (0x7C, '◄'), // triangle45left
    (0x7D, '►'), // triangle45right
    (0x7E, '▲'), // triangle45up
    (0x80, '▼'), // triangle45down
    (0x81, '▲'), // trianglecentup
    (0x82, '▼'), // trianglecentdwn
    (0x83, '◄'), // trianglecentleft
    (0x84, '►'), // trianglecentrt
    (0x85, '◄'), // headleft
    (0x86, '►'), // headright
    (0x87, '▲'), // headup
];

const WEBDINGS: [(u8, char); 3] = [
    (0x63, '□'), // boxopen
    (0x67, '■'), // boxsolid
    (0x6E, '●'), // circlesolid
];

