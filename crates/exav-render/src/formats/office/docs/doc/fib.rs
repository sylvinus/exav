//! The file information block, read by `exav_unpack::fib`, and the text it
//! locates: the piece table ([MS-DOC] 2.5, 2.9.38).

use crate::formats::office::common::bytes::{Cur, u16_at, u32_at};
use crate::formats::office::docs::error::{Error, Result};
pub use exav_unpack::fib::{Fib, idx};

/// The block at the start of a `WordDocument` stream.
pub fn read(wd: &[u8]) -> Result<Fib> {
    use exav_unpack::fib::Error as E;
    Fib::read(wd).map_err(|e| match e {
        E::TooShort => Error::Malformed("the WordDocument stream is too short".into()),
        E::NotWord(ident) => Error::Unsupported(format!(
            "Word document of an unknown kind (identifier {ident:#06x})"
        )),
        E::Cut => Error::Malformed("the file information block is too short".into()),
    })
}

/// A sum of character counts as a character position, saturating.
pub fn cp(sum: i64) -> u32 {
    u32::try_from(sum).unwrap_or(u32::MAX)
}

/// One piece of text: characters `cp0..cp1`, at byte `fc` of the
/// WordDocument stream.
#[derive(Clone, Debug)]
pub struct Piece {
    pub cp0: u32,
    pub cp1: u32,
    pub fc: u32,
    pub compressed: bool,
    pub prm: u16,
}

impl Piece {
    pub fn unit(&self) -> u32 {
        if self.compressed { 1 } else { 2 }
    }

    pub fn fc_of(&self, cp: u32) -> u32 {
        self.fc
            .saturating_add((cp - self.cp0).saturating_mul(self.unit()))
    }
}

pub struct Clx {
    pub pieces: Vec<Piece>,
    /// The grpprls of Prm1 modifiers.
    pub prcs: Vec<Vec<u8>>,
}

pub fn read_clx(tbl: &[u8], off: usize, len: usize) -> Result<Clx> {
    let d = tbl
        .get(off..off.saturating_add(len).min(tbl.len()))
        .ok_or_else(|| Error::Malformed("the piece table is outside the table stream".into()))?;
    let mut c = Cur::new(d);
    let mut prcs = vec![];
    loop {
        match c.u8() {
            1 => {
                let n = usize::from(c.u16());
                prcs.push(c.bytes(n).to_vec());
                if prcs.len() > 1 << 15 {
                    return Err(Error::Malformed("too many property modifier groups".into()));
                }
            }
            2 => break,
            _ => {
                return Err(Error::Malformed(
                    "no piece table in the table stream".into(),
                ));
            }
        }
        if c.short {
            return Err(Error::Malformed("the piece table is cut short".into()));
        }
    }
    let lcb = c.u32() as usize;
    let plc = c.bytes(lcb);
    // n + 1 CPs of 4 bytes and n Pcd of 8 bytes.
    let n = plc.len().saturating_sub(4) / 12;
    let mut pieces = Vec::with_capacity(n);
    for i in 0..n {
        let cp0 = u32_at(plc, 4 * i);
        let cp1 = u32_at(plc, 4 * (i + 1));
        let pcd = 4 * (n + 1) + 8 * i;
        let fcc = u32_at(plc, pcd + 2);
        let prm = u16_at(plc, pcd + 6);
        let compressed = fcc & 0x4000_0000 != 0;
        let fc = fcc & 0x3FFF_FFFF;
        if cp1 < cp0 {
            return Err(Error::Malformed("pieces out of order".into()));
        }
        pieces.push(Piece {
            cp0,
            cp1,
            fc: if compressed { fc / 2 } else { fc },
            compressed,
            prm,
        });
    }
    if pieces.is_empty() {
        return Err(Error::Malformed("the document has no text".into()));
    }
    Ok(Clx { pieces, prcs })
}

const CP1252_HIGH: [u16; 32] = [
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039,
    0x0152, 0x008D, 0x017D, 0x008F, 0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
];

/// The text of every piece as UTF-16 code units, indexed by CP.
pub fn read_text(wd: &[u8], pieces: &[Piece], total: usize) -> Vec<u16> {
    read_text_in(wd, pieces, total, None)
}

/// [`read_text`], the 8-bit characters in a code page of 256 entries rather
/// than Windows 1252 (a Word 6 or 95 file keeps the document's own).
pub fn read_text_in(
    wd: &[u8],
    pieces: &[Piece],
    total: usize,
    table: Option<&[u16; 256]>,
) -> Vec<u16> {
    let mut out = vec![0x0Du16; total];
    for p in pieces {
        let (a, b) = (p.cp0 as usize, (p.cp1 as usize).min(total));
        if a >= b {
            continue;
        }
        let fc = p.fc as usize;
        for (k, slot) in out[a..b].iter_mut().enumerate() {
            *slot = if p.compressed {
                match wd.get(fc + k) {
                    Some(&c) if table.is_some_and(|_| c >= 0x80) => {
                        table.map_or(u16::from(c), |t| t[usize::from(c)])
                    }
                    Some(&c) if (0x80..0xA0).contains(&c) => CP1252_HIGH[usize::from(c - 0x80)],
                    Some(&c) => u16::from(c),
                    None => 0x0D,
                }
            } else {
                match wd.get(fc + 2 * k..fc + 2 * k + 2) {
                    Some(&[x, y]) => u16::from_le_bytes([x, y]),
                    _ => 0x0D,
                }
            };
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn piece_table_with_both_encodings() {
        // Clx: one piece of 3 compressed characters at byte 0x100, one of 2
        // UTF-16 characters at 0x200.
        let mut plc = vec![];
        for cp in [0u32, 3, 5] {
            plc.extend_from_slice(&cp.to_le_bytes());
        }
        for (fc, compressed) in [(0x100u32, true), (0x200, false)] {
            plc.extend_from_slice(&[0, 0]);
            let v = if compressed {
                (fc * 2) | 0x4000_0000
            } else {
                fc
            };
            plc.extend_from_slice(&v.to_le_bytes());
            plc.extend_from_slice(&[0, 0]);
        }
        let mut clx = vec![2u8];
        clx.extend_from_slice(&(plc.len() as u32).to_le_bytes());
        clx.extend_from_slice(&plc);
        let c = read_clx(&clx, 0, clx.len()).unwrap();
        assert_eq!(c.pieces.len(), 2);
        assert_eq!((c.pieces[0].fc, c.pieces[0].compressed), (0x100, true));
        let mut wd = vec![0u8; 0x300];
        wd[0x100..0x103].copy_from_slice(&[b'a', 0x93, b'c']);
        wd[0x200..0x204].copy_from_slice(&[0x41, 0x26, 0x42, 0x00]);
        let t = read_text(&wd, &c.pieces, 5);
        assert_eq!(t, vec![0x61, 0x201C, 0x63, 0x2641, 0x42]);
    }

    #[test]
    fn a_piece_table_without_pieces_is_refused() {
        assert!(read_clx(&[2, 4, 0, 0, 0, 0, 0, 0, 0], 0, 9).is_err());
        assert!(read_clx(&[7], 0, 1).is_err());
    }

    #[test]
    fn a_block_that_is_not_one_says_why() {
        assert!(matches!(read(&[0; 100]), Err(Error::Malformed(_))));
        assert!(matches!(read(&[0; 200]), Err(Error::Unsupported(_))));
    }
}
