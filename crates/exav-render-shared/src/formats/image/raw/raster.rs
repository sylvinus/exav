//! Sensor samples of uncompressed layouts: 8 to 16 bits a sample, packed or
//! in bytes.

/// How the bits of a sample lie in the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Order {
    /// Samples follow each other, the first in the high bits of the first byte
    /// (TIFF's, for any depth not a multiple of 8).
    MsbFirst,
    /// Two bytes a sample, the low one first.
    Le16,
    /// Two bytes a sample, the high one first.
    Be16,
}

/// Bytes of `count` samples of `bits` bits, in the order of a row that
/// begins on a byte.
pub(super) fn row_bytes(count: usize, bits: u32) -> Option<usize> {
    count
        .checked_mul(bits as usize)?
        .checked_add(7)
        .map(|b| b / 8)
}

/// Reads `out.len()` samples from the start of `src`. `false` when `src` holds
/// fewer, `out` is then partly written.
pub(super) fn unpack(src: &[u8], bits: u32, order: Order, out: &mut [u16]) -> bool {
    let n = out.len();
    if !(1..=16).contains(&bits) || row_bytes(n, bits).is_none_or(|b| b > src.len()) {
        return false;
    }
    match (bits, order) {
        (8, _) => {
            for (o, &b) in out.iter_mut().zip(src) {
                *o = u16::from(b);
            }
        }
        (16, Order::Le16) => {
            for (o, b) in out.iter_mut().zip(src.as_chunks::<2>().0) {
                *o = u16::from_le_bytes(*b);
            }
        }
        (16, _) => {
            for (o, b) in out.iter_mut().zip(src.as_chunks::<2>().0) {
                *o = u16::from_be_bytes(*b);
            }
        }
        _ => {
            let (mut acc, mut have) = (0u32, 0u32);
            let mut bytes = src.iter();
            for o in out.iter_mut() {
                while have < bits {
                    acc = (acc << 8) | u32::from(*bytes.next().unwrap_or(&0));
                    have += 8;
                }
                *o = ((acc >> (have - bits)) & ((1 << bits) - 1)) as u16;
                have -= bits;
                acc &= (1 << have) - 1;
            }
        }
    }
    true
}
