//! Canonical Huffman codes given by their lengths, shorter codes first and in
//! symbol order within a length. Only complete codes are taken.

use super::{Fail, Input, Res};

/// How many bits a lookup resolves; longer codes are walked bit by bit.
const TABLE_BITS: u32 = 10;

/// An empty table holds no code; decoding with it is an error.
#[derive(Default)]
pub(super) struct Huffman {
    /// The only symbol, which takes no bits.
    single: Option<u16>,
    /// How many codes have each length.
    count: Vec<u16>,
    /// The symbols in code order.
    symbols: Vec<u16>,
    /// `symbol | length << 9` for the codes of up to `TABLE_BITS` bits, else 0.
    table: Vec<u16>,
}

const TOO_FEW: &str = "while building a tree: not enough leaf nodes in code lengths";
const TOO_MANY: &str = "while building a tree: too many leaf nodes in code lengths";

impl Huffman {
    pub(super) fn set_single(&mut self, symbol: u16) {
        self.single = Some(symbol);
    }

    /// Take the code of `lengths`, one per symbol (at most 512), 0 for unused.
    pub(super) fn build(&mut self, lengths: &[u8]) -> Res<()> {
        self.single = None;
        self.symbols.clear();
        self.table.clear();
        self.count.clear();
        self.count.resize(256, 0);
        for &l in lengths {
            self.count[usize::from(l)] += 1;
        }
        let used = lengths.len() - usize::from(self.count[0]);
        self.count[0] = 0;
        if used < 2 {
            return Err(Fail::Bad(TOO_FEW));
        }
        // `open` is the codes of the current length that are still free.
        let (mut open, mut placed, mut longest) = (1usize, 0usize, 0usize);
        for (len, &n) in self.count.iter().enumerate().skip(1) {
            open *= 2;
            let n = usize::from(n);
            open = open.checked_sub(n).ok_or(Fail::Bad(TOO_MANY))?;
            placed += n;
            if placed == used {
                longest = len;
                break;
            }
            if open > used - placed {
                return Err(Fail::Bad(TOO_FEW));
            }
        }
        if longest == 0 || open != 0 {
            return Err(Fail::Bad(TOO_FEW));
        }
        self.count.truncate(longest + 1);

        self.table.resize(1 << TABLE_BITS, 0);
        let mut code = 0usize;
        for len in 1..=longest {
            code <<= 1;
            if self.count[len] == 0 {
                continue;
            }
            for (symbol, &l) in lengths.iter().enumerate() {
                if usize::from(l) != len {
                    continue;
                }
                self.symbols.push(symbol as u16);
                if len <= TABLE_BITS as usize {
                    let spare = TABLE_BITS as usize - len;
                    let entry = symbol as u16 | (len as u16) << 9;
                    self.table[code << spare..(code + 1) << spare].fill(entry);
                    code += 1;
                }
            }
        }
        Ok(())
    }

    pub(super) fn decode(&self, input: &mut Input) -> Res<u16> {
        if let Some(s) = self.single {
            return Ok(s);
        }
        if self.table.is_empty() {
            return Err(Fail::Bad(TOO_FEW));
        }
        let entry = self.table[input.peek(TABLE_BITS)? as usize];
        if entry != 0 {
            input.consume(u32::from(entry >> 9))?;
            return Ok(entry & 0x1ff);
        }
        // The position within the codes of the current length.
        let (mut at, mut first) = (0usize, 0usize);
        for &n in &self.count[1..] {
            let n = usize::from(n);
            at = at * 2 + usize::from(input.bit()?);
            if at < n {
                return Ok(self.symbols[first + at]);
            }
            at -= n;
            first += n;
        }
        // A complete code resolves within its longest length.
        Err(Fail::Bad(TOO_FEW))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(lengths: &[u8], data: &[u8], n: usize) -> Vec<u16> {
        let mut h = Huffman::default();
        h.build(lengths).ok().unwrap();
        let mut src = data;
        let mut input = Input::new(&mut src, false);
        (0..n).map(|_| h.decode(&mut input).ok().unwrap()).collect()
    }

    /// Codes longer than the lookup resolve as the short ones do.
    #[test]
    fn long_codes_decode() {
        // Three codes of 2 bits (00, 01, 10), then one each of 3 to 11 bits
        // (110, 1110, ...) and two of 12: 111111111110 and 111111111111.
        let mut lengths = vec![2u8, 2, 2];
        lengths.extend(3..=12);
        lengths.push(12);
        // "111111111111", "111111111110", "10"
        assert_eq!(decode(&lengths, &[0xff, 0xff, 0xfe, 0x80], 3), [13, 12, 2]);
    }

    #[test]
    fn an_incomplete_or_overfull_code_is_refused() {
        let mut h = Huffman::default();
        for lengths in [&[1u8, 2][..], &[1, 1, 1], &[0, 1], &[0, 0], &[2, 2, 2]] {
            assert!(h.build(lengths).is_err(), "{lengths:?}");
        }
        assert!(h.build(&[2, 2, 2, 2]).is_ok());
    }
}
