// Keep in sync with `hayro-postscript/src/string/ascii_hex.rs`.

use crate::hayro::syntax::filter::{Output, Step};
use crate::hayro::syntax::trivia::is_white_space_character;

/// Decodes at most `max` bytes. A byte that is no hexadecimal digit ends the
/// output there, as damage.
pub(crate) fn decode_bounded(data: &[u8], max: usize) -> Step {
    let mut out = Output::bounded(max);
    let damaged = decode_into(data, &mut out);
    if out.cut {
        return Step::cut(out.data, max);
    }
    Step::with_damage(out.data, data, damaged)
}

/// Whether the input is damaged after what was decoded.
pub(crate) fn decode_into(data: &[u8], out: &mut Output<'_>) -> bool {
    let end = data.iter().position(|&b| b == b'>').unwrap_or(data.len());
    let mut digits = data[..end]
        .iter()
        .copied()
        .filter(|&b| !is_white_space_character(b));
    let mut damaged = false;
    while let Some(hi) = digits.next() {
        if out.full() {
            // Another byte would follow: the output does not fit.
            out.cut = true;
            break;
        }
        let Some(high) = decode_hex_digit(hi) else {
            damaged = true;
            break;
        };
        let low = match digits.next() {
            Some(lo) => match decode_hex_digit(lo) {
                Some(low) => low,
                None => {
                    damaged = true;
                    break;
                }
            },
            None => 0,
        };
        out.data.push(high << 4 | low);
        if !out.full() && out.over() {
            break;
        }
    }
    damaged
}

#[inline(always)]
pub(crate) fn decode_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'A'..=b'F' => Some(c - b'A' + 10),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::hayro::syntax::filter::ascii_hex::decode_bounded;

    fn decode(data: &[u8]) -> Option<Vec<u8>> {
        Some(decode_bounded(data, usize::MAX).data)
    }

    #[test]
    fn decode_simple() {
        let input = b"AF3E2901>";
        assert_eq!(decode(input).unwrap(), vec![0xaf, 0x3e, 0x29, 0x01]);
    }

    #[test]
    fn decode_whitespaces() {
        let input = b"AF3   E2   901>";
        assert_eq!(decode(input).unwrap(), vec![0xaf, 0x3e, 0x29, 0x01]);
    }

    #[test]
    fn decode_without_gt() {
        let input = b"AF3E2901";
        assert_eq!(decode(input).unwrap(), vec![0xaf, 0x3e, 0x29, 0x01]);
    }

    #[test]
    fn decode_with_padding() {
        let input = b"AF3E291>";
        assert_eq!(decode(input).unwrap(), vec![0xaf, 0x3e, 0x29, 0x10]);
    }
}
