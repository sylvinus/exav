use crate::hayro::syntax::filter::{Output, Step};
use crate::hayro::syntax::reader::Reader;
use crate::hayro::syntax::trivia::is_white_space_character;
use alloc::vec::Vec;

/// Decodes at most `max` bytes. A byte that is no digit of the encoding ends
/// the output there, as damage.
pub(crate) fn decode_bounded(data: &[u8], max: usize) -> Step {
    let mut out = Output::bounded(max);
    out.data.reserve((data.len() * 4 / 5).min(max));
    let damaged = decode_into(data, &mut out);
    if out.data.len() > max {
        return Step::cut(out.data, max);
    }
    Step::with_damage(out.data, data, damaged)
}

/// Whether the input is damaged after what was decoded.
pub(crate) fn decode_into(data: &[u8], out: &mut Output<'_>) -> bool {
    const POW_85: [u32; 5] = [52200625, 614125, 7225, 85, 1];

    let mut reader = Reader::new(data);

    let mut read_byte = || -> Option<u8> {
        loop {
            let b = reader.read_byte()?;

            if !is_white_space_character(b) {
                return Some(b);
            }
        }
    };

    // `false`: the group cannot be decoded (a single digit, or a value past 32
    // bits).
    let flush_group = |group: &mut Vec<u8>, decoded: &mut Vec<u8>| -> bool {
        let (digits, output_len): ([u32; 5], usize) = match group.len() {
            0 => return true,
            1 => return false,
            2 => (
                [group[0], group[1], b'u', b'u', b'u'].map(|b| (b - b'!') as u32),
                1,
            ),
            3 => (
                [group[0], group[1], group[2], b'u', b'u'].map(|b| (b - b'!') as u32),
                2,
            ),
            4 => (
                [group[0], group[1], group[2], group[3], b'u'].map(|b| (b - b'!') as u32),
                3,
            ),
            5 => (
                [group[0], group[1], group[2], group[3], group[4]].map(|b| (b - b'!') as u32),
                4,
            ),
            _ => unreachable!(),
        };

        let value = (|| {
            digits[0]
                .checked_mul(POW_85[0])?
                .checked_add(digits[1].checked_mul(POW_85[1])?)?
                .checked_add(digits[2].checked_mul(POW_85[2])?)?
                .checked_add(digits[3].checked_mul(POW_85[3])?)?
                .checked_add(digits[4])
        })();
        let Some(value) = value else {
            return false;
        };

        decoded.extend_from_slice(&value.to_be_bytes()[..output_len]);
        group.clear();
        true
    };

    let mut group = Vec::with_capacity(5);

    loop {
        if out.over() {
            return false;
        }
        let Some(b) = read_byte() else {
            // Be lenient and accept what we have (see PDFBOX-5910).
            return !flush_group(&mut group, &mut out.data);
        };

        match b {
            b'!'..=b'u' => {
                group.push(b);

                if group.len() == 5 && !flush_group(&mut group, &mut out.data) {
                    return true;
                }
            }
            b'z' => {
                if !flush_group(&mut group, &mut out.data) {
                    return true;
                }
                out.data.extend_from_slice(&[0, 0, 0, 0]);
            }
            b'~' => {
                // Lenient: accept a missing `>`.
                return !flush_group(&mut group, &mut out.data);
            }
            _ => return true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::decode_bounded;

    fn decode(data: &[u8]) -> Vec<u8> {
        decode_bounded(data, usize::MAX).data
    }

    #[test]
    fn decodes_groups_and_zeros() {
        assert_eq!(decode(b"87cURDZ~>"), b"Hello");
        assert_eq!(decode(b"z~>"), [0, 0, 0, 0]);
    }

    #[test]
    fn a_byte_that_is_no_digit_ends_the_output() {
        let step = decode_bounded(b"87cURDZ\x01more~>", usize::MAX);
        assert!(step.part_way);
        assert!(step.data.starts_with(b"Hell"));
    }

    #[test]
    fn the_output_is_cut_at_the_bound() {
        let step = decode_bounded(b"zzzzzzzz~>", 8);
        assert!(step.truncated);
        assert_eq!(step.data.len(), 8);
    }
}
