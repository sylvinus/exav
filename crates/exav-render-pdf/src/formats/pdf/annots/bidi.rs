//! Right-to-left text for the notes and form values this crate lays out itself,
//! a character at a time: Arabic letters as the joined forms Unicode has, and
//! the order of a line. The directions are those of Unicode's bidirectional
//! algorithm (UAX 9) without explicit embeddings, which show as their text.

/// A character to show, in the order it is read.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Read {
    pub(super) ch: char,
    /// Odd: right to left.
    pub(super) level: u8,
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Left,
    Right,
    Number,
    Neutral,
    /// Goes with the character before it.
    Mark,
}

fn way(c: char) -> Way {
    match u32::from(c) {
        0x0300..=0x036F
        | 0x0591..=0x05BD
        | 0x05BF
        | 0x05C1..=0x05C2
        | 0x05C4..=0x05C5
        | 0x05C7
        | 0x0610..=0x061A
        | 0x064B..=0x065F
        | 0x0670
        | 0x06D6..=0x06DC
        | 0x06DF..=0x06E4
        | 0x06E7..=0x06E8
        | 0x06EA..=0x06ED
        | 0xFB1E => Way::Mark,
        0x30..=0x39 | 0x0660..=0x0669 | 0x06F0..=0x06F9 => Way::Number,
        0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFC => Way::Right,
        _ if c.is_alphabetic() => Way::Left,
        _ => Way::Neutral,
    }
}

/// Embedding controls and joiners, which have no glyph.
fn unseen(c: char) -> bool {
    matches!(u32::from(c), 0x061C | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF)
}

/// Whether a character of [`read`] is of a script whose letters join or move in
/// a way that is not done here.
pub(super) fn needs_a_shaper(c: char) -> bool {
    match u32::from(c) {
        // Arabic letters with no entry in `JOINED`: [`read`] turned the others.
        0x0620..=0x06FF => c.is_alphabetic() && way(c) == Way::Right && c != TATWEEL,
        // More of them, Syriac, N'Ko, Mandaic.
        0x0700..=0x074F | 0x0750..=0x077F | 0x07C0..=0x07FF | 0x0840..=0x08FF => true,
        // The scripts of India, Myanmar, Cambodia, and Mongolian.
        0x0900..=0x0DFF | 0x1000..=0x109F | 0x1780..=0x18AF => true,
        _ => false,
    }
}

/// A letter, its isolated form, and how many forms follow from there: alone,
/// after a letter, before one, between two. A letter of two never joins the
/// next, and one of one form joins none.
const JOINED: [(char, u32, u8); 49] = [
    ('\u{0621}', 0xFE80, 1),
    ('\u{0622}', 0xFE81, 2),
    ('\u{0623}', 0xFE83, 2),
    ('\u{0624}', 0xFE85, 2),
    ('\u{0625}', 0xFE87, 2),
    ('\u{0626}', 0xFE89, 4),
    ('\u{0627}', 0xFE8D, 2),
    ('\u{0628}', 0xFE8F, 4),
    ('\u{0629}', 0xFE93, 2),
    ('\u{062A}', 0xFE95, 4),
    ('\u{062B}', 0xFE99, 4),
    ('\u{062C}', 0xFE9D, 4),
    ('\u{062D}', 0xFEA1, 4),
    ('\u{062E}', 0xFEA5, 4),
    ('\u{062F}', 0xFEA9, 2),
    ('\u{0630}', 0xFEAB, 2),
    ('\u{0631}', 0xFEAD, 2),
    ('\u{0632}', 0xFEAF, 2),
    ('\u{0633}', 0xFEB1, 4),
    ('\u{0634}', 0xFEB5, 4),
    ('\u{0635}', 0xFEB9, 4),
    ('\u{0636}', 0xFEBD, 4),
    ('\u{0637}', 0xFEC1, 4),
    ('\u{0638}', 0xFEC5, 4),
    ('\u{0639}', 0xFEC9, 4),
    ('\u{063A}', 0xFECD, 4),
    ('\u{0641}', 0xFED1, 4),
    ('\u{0642}', 0xFED5, 4),
    ('\u{0643}', 0xFED9, 4),
    ('\u{0644}', 0xFEDD, 4),
    ('\u{0645}', 0xFEE1, 4),
    ('\u{0646}', 0xFEE5, 4),
    ('\u{0647}', 0xFEE9, 4),
    ('\u{0648}', 0xFEED, 2),
    ('\u{0649}', 0xFEEF, 2),
    ('\u{064A}', 0xFEF1, 4),
    ('\u{0679}', 0xFB66, 4),
    ('\u{067E}', 0xFB56, 4),
    ('\u{0686}', 0xFB7A, 4),
    ('\u{0688}', 0xFB88, 2),
    ('\u{0691}', 0xFB8C, 2),
    ('\u{0698}', 0xFB8A, 2),
    ('\u{06A9}', 0xFB8E, 4),
    ('\u{06AF}', 0xFB92, 4),
    ('\u{06BA}', 0xFB9E, 2),
    ('\u{06BE}', 0xFBAA, 4),
    ('\u{06C1}', 0xFBA6, 4),
    ('\u{06CC}', 0xFBFC, 4),
    ('\u{06D2}', 0xFBAE, 2),
];

fn joined(c: char) -> Option<(u32, u8)> {
    if !('\u{0621}'..='\u{06D2}').contains(&c) {
        return None;
    }
    JOINED
        .binary_search_by_key(&c, |(letter, ..)| *letter)
        .ok()
        .map(|i| (JOINED[i].1, JOINED[i].2))
}

const TATWEEL: char = '\u{0640}';
const NO_JOIN: char = '\u{200C}';
const JOIN: char = '\u{200D}';

/// Whether `c` joins the letter after it, and the one before it.
fn joins(c: char) -> (bool, bool) {
    if c == TATWEEL || c == JOIN {
        return (true, true);
    }
    joined(c).map_or((false, false), |(_, forms)| (forms == 4, forms >= 2))
}

/// The letters of `text` in their joined forms, a lam and its alef as one.
fn shaped(text: &str) -> Vec<char> {
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text
        .chars()
        .filter(|&c| !unseen(c) || c == NO_JOIN || c == JOIN)
        .peekable();
    // Whether the letter before, marks apart, joins the next.
    let mut before = false;
    while let Some(c) = chars.next() {
        if way(c) == Way::Mark {
            out.push(c);
            continue;
        }
        let (next, previous) = joins(c);
        if c == NO_JOIN || c == JOIN {
            before = c == JOIN;
            continue;
        }
        let after_one = before && previous;
        if c == '\u{0644}'
            && let Some(form) = chars.peek().and_then(|c| match c {
                '\u{0622}' => Some(0xFEF5),
                '\u{0623}' => Some(0xFEF7),
                '\u{0625}' => Some(0xFEF9),
                '\u{0627}' => Some(0xFEFB),
                _ => None,
            })
        {
            chars.next();
            out.extend(char::from_u32(form + u32::from(after_one)));
            before = false;
            continue;
        }
        before = next;
        let Some((alone, _)) = joined(c) else {
            out.push(c);
            continue;
        };
        let before_one = next && {
            let mut ahead = chars.clone();
            ahead
                .find(|&c| way(c) != Way::Mark)
                .is_some_and(|c| joins(c).1)
        };
        let form = alone + u32::from(after_one) + 2 * u32::from(before_one);
        out.push(char::from_u32(form).unwrap_or(c));
    }
    out
}

fn mirrored(c: char) -> char {
    match c {
        '(' => ')',
        ')' => '(',
        '[' => ']',
        ']' => '[',
        '{' => '}',
        '}' => '{',
        '<' => '>',
        '>' => '<',
        '\u{AB}' => '\u{BB}',
        '\u{BB}' => '\u{AB}',
        _ => c,
    }
}

/// The characters of a paragraph as they are to be drawn, in the order they are
/// read. Lines are cut from it, then put in order by [`visual`].
pub(super) fn read(text: &str) -> Vec<Read> {
    if text.chars().all(|c| u32::from(c) < 0x0590) {
        let left = |ch| Read { ch, level: 0 };
        return text.chars().map(left).collect();
    }
    let chars = shaped(text);
    let mut ways: Vec<Way> = chars.iter().map(|&c| way(c)).collect();
    let base = ways
        .iter()
        .find_map(|w| match w {
            Way::Left => Some(0),
            Way::Right => Some(1),
            _ => None,
        })
        .unwrap_or(0);
    let outer = if base == 1 { Way::Right } else { Way::Left };
    for i in 1..ways.len() {
        // A separator between two digits is of the number.
        if ways[i] == Way::Neutral
            && matches!(
                chars[i],
                '.' | ',' | ':' | '/' | '-' | '\u{066B}' | '\u{066C}'
            )
            && ways[i - 1] == Way::Number
            && ways.get(i + 1) == Some(&Way::Number)
        {
            ways[i] = Way::Number;
        }
    }
    let mut levels = vec![base; chars.len()];
    let mut strong = outer;
    let mut i = 0;
    while i < ways.len() {
        match ways[i] {
            Way::Left | Way::Right => {
                strong = ways[i];
                levels[i] = if strong == Way::Right { 1 } else { base * 2 };
                i += 1;
            }
            // Inside right-to-left text a number still reads left to right.
            Way::Number => {
                levels[i] = if strong == Way::Right { 2 } else { base * 2 };
                i += 1;
            }
            Way::Mark => {
                levels[i] = if i == 0 { base } else { levels[i - 1] };
                i += 1;
            }
            Way::Neutral => {
                let end = (i..ways.len())
                    .find(|&j| !matches!(ways[j], Way::Neutral | Way::Mark))
                    .unwrap_or(ways.len());
                let next = match ways.get(end) {
                    Some(Way::Number) => strong,
                    Some(&w) => w,
                    None => outer,
                };
                let level = match (strong == next, next) {
                    (false, _) => base,
                    (true, Way::Right) => 1,
                    (true, _) => base * 2,
                };
                levels[i..end].fill(level);
                i = end;
            }
        }
    }
    chars
        .into_iter()
        .zip(levels)
        .map(|(ch, level)| Read {
            ch: if level % 2 == 1 { mirrored(ch) } else { ch },
            level,
        })
        .collect()
}

/// Whether `ch` stays after the character it follows when a line is turned.
pub(super) fn is_mark(ch: char) -> bool {
    way(ch) == Way::Mark
}

/// Puts a line in the order it is drawn, from the left. `of` gives the level of
/// an item and whether it is a mark.
pub(super) fn visual<T: Copy>(line: &mut [T], of: impl Fn(&T) -> (u8, bool)) {
    let most = line.iter().map(|t| of(t).0).max().unwrap_or(0);
    for level in (1..=most).rev() {
        for run in line.chunk_by_mut(|a, b| (of(a).0 >= level) == (of(b).0 >= level)) {
            if of(&run[0]).0 < level {
                continue;
            }
            run.reverse();
            // A mark is still drawn after its letter.
            let mut start = 0;
            for i in 0..run.len() {
                if !of(&run[i]).1 {
                    run[start..=i].reverse();
                    start = i + 1;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{read, visual};

    fn shown(text: &str) -> String {
        let mut line = read(text);
        visual(&mut line, |r| (r.level, super::is_mark(r.ch)));
        line.iter().map(|r| r.ch).collect()
    }

    #[test]
    fn a_line_is_put_in_the_order_it_is_drawn() {
        assert_eq!(shown("plain (1)"), "plain (1)");
        assert_eq!(shown("אבג"), "גבא");
        // Numbers and Latin words keep theirs, brackets are turned.
        assert_eq!(shown("אב 12.5 גד"), "דג 12.5 בא");
        assert_eq!(shown("אב (cd ef) ג"), "ג (cd ef) בא");
        assert_eq!(shown("ab אבג cd"), "ab גבא cd");
        assert_eq!(shown("ab: אב, גד."), "ab: דג ,בא.");
        // A point stays on its letter.
        assert_eq!(shown("א\u{5B8}ב"), "בא\u{5B8}");
        assert_eq!(shown("א\u{5B8}\u{5BC}ב"), "בא\u{5B8}\u{5BC}");
    }

    #[test]
    fn arabic_letters_take_their_joined_forms() {
        // Alone, before, between, after.
        assert_eq!(shown("ب"), "\u{FE8F}");
        assert_eq!(shown("ببب"), "\u{FE90}\u{FE92}\u{FE91}");
        // Alef joins only the letter before it.
        assert_eq!(shown("باب"), "\u{FE8F}\u{FE8E}\u{FE91}");
        // Lam and alef are one, after a letter or not.
        assert_eq!(shown("لا"), "\u{FEFB}");
        assert_eq!(shown("بلا"), "\u{FEFC}\u{FE91}");
        // A mark is between two joined letters without parting them; the
        // non-joiner parts them.
        assert_eq!(shown("ب\u{64E}ب"), "\u{FE90}\u{FE91}\u{64E}");
        assert_eq!(shown("ب\u{200C}ب"), "\u{FE8F}\u{FE8F}");
    }

    #[test]
    fn the_letters_are_sorted() {
        assert!(super::JOINED.is_sorted_by_key(|(letter, ..)| *letter));
    }
}
