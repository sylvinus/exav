//! The file information block of a Word 97 to 2003 document, at the start of
//! its `WordDocument` stream ([MS-DOC] 2.5.1): the flags, the lengths of the
//! parts of the text, and the `(offset, size)` pairs that locate the other
//! structures in the table stream.

use crate::bytes::{u16_at, u32_at};

/// `wIdent` of a Word document.
pub const W_IDENT: u16 = 0xA5EC;
/// `fEncrypted`, in the flags word.
pub const ENCRYPTED: u16 = 0x0100;
/// `fWhichTblStm`, in the flags word: the table stream is `1Table`.
pub const WHICH_TABLE: u16 = 0x0200;
/// The flags word is at this offset of the stream, in every version of Word.
const FLAGS_AT: usize = 10;
/// The bytes a stream needs for a block to be read from it.
const MIN_LEN: usize = 154;
/// Pairs of `FibRgFcLcb97` read, at most.
const MAX_PAIRS: usize = 512;

/// The flags word of a `WordDocument` stream, if `head`, the start of it, has
/// one.
pub fn flags(head: &[u8]) -> Option<u16> {
    Some(u16::from_le_bytes(
        head.get(FLAGS_AT..FLAGS_AT + 2)?.try_into().ok()?,
    ))
}

/// Whether the stream says it is encrypted: `fEncrypted` of its flags word.
pub fn is_encrypted(head: &[u8]) -> bool {
    flags(head).is_some_and(|f| f & ENCRYPTED != 0)
}

/// Why a block was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The stream is too short to hold one.
    TooShort,
    /// `wIdent` is not Word's.
    NotWord(u16),
    /// The block has fewer long words than the ones read.
    Cut,
}

pub struct Fib {
    pub n_fib: u16,
    pub which_table: bool,
    pub encrypted: bool,
    pub ccp_text: i64,
    pub ccp_ftn: i64,
    pub ccp_hdd: i64,
    pub ccp_atn: i64,
    pub ccp_edn: i64,
    pub ccp_txbx: i64,
    pub ccp_hdr_txbx: i64,
    /// The (fc, lcb) pairs of FibRgFcLcb97, as many as the file has.
    pub pairs: Vec<(u32, u32)>,
}

/// Indexes into FibRgFcLcb97's pairs.
pub mod idx {
    pub const STSHF: usize = 1;
    pub const PLCFFND_REF: usize = 2;
    pub const PLCFFND_TXT: usize = 3;
    pub const PLCFAND_REF: usize = 4;
    pub const PLCFAND_TXT: usize = 5;
    pub const PLCF_SED: usize = 6;
    pub const PLCF_HDD: usize = 11;
    pub const PLCF_BTE_CHPX: usize = 12;
    pub const PLCF_BTE_PAPX: usize = 13;
    pub const STTBF_FFN: usize = 15;
    pub const STTBF_BKMK: usize = 21;
    pub const PLCF_BKF: usize = 22;
    pub const PLCF_BKL: usize = 23;
    pub const DOP: usize = 31;
    pub const CLX: usize = 33;
    pub const GRP_XST_ATN_OWNERS: usize = 36;
    pub const PLC_SPA_MOM: usize = 40;
    pub const PLC_SPA_HDR: usize = 41;
    pub const PLCF_ATN_BKF: usize = 42;
    pub const PLCF_ATN_BKL: usize = 43;
    pub const PLCFEND_REF: usize = 46;
    pub const PLCFEND_TXT: usize = 47;
    pub const DGG_INFO: usize = 50;
    pub const PLCFTXBX_TXT: usize = 56;
    pub const PLCF_HDR_TXBX_TXT: usize = 58;
    pub const PLF_LST: usize = 73;
    pub const PLF_LFO: usize = 74;
}

impl Fib {
    /// The block at the start of a `WordDocument` stream.
    pub fn read(wd: &[u8]) -> Result<Fib, Error> {
        if wd.len() < MIN_LEN {
            return Err(Error::TooShort);
        }
        let w_ident = u16_at(wd, 0);
        if w_ident != W_IDENT {
            return Err(Error::NotWord(w_ident));
        }
        let n_fib = u16_at(wd, 2);
        let flags = u16_at(wd, FLAGS_AT);
        let csw = usize::from(u16_at(wd, 32));
        let w_lw = 34 + csw * 2;
        let cslw = usize::from(u16_at(wd, w_lw));
        let lw = w_lw + 2;
        let w_fc = lw + cslw * 4;
        let cb = usize::from(u16_at(wd, w_fc));
        let mut pairs = Vec::with_capacity(cb.min(MAX_PAIRS));
        for i in 0..cb.min(MAX_PAIRS) {
            let p = w_fc + 2 + 8 * i;
            if p + 8 > wd.len() {
                break;
            }
            pairs.push((u32_at(wd, p), u32_at(wd, p + 4)));
        }
        let lwv = |i: usize| i64::from(u32_at(wd, lw + 4 * i) as i32);
        if cslw < 15 {
            return Err(Error::Cut);
        }
        Ok(Fib {
            n_fib,
            which_table: flags & WHICH_TABLE != 0,
            encrypted: flags & ENCRYPTED != 0,
            ccp_text: lwv(3).max(0),
            ccp_ftn: lwv(4).max(0),
            ccp_hdd: lwv(5).max(0),
            ccp_atn: lwv(7).max(0),
            ccp_edn: lwv(8).max(0),
            ccp_txbx: lwv(9).max(0),
            ccp_hdr_txbx: lwv(10).max(0),
            pairs,
        })
    }

    /// The (offset, size) of a structure in the table stream; (0, 0) when the
    /// file has no such pair.
    pub fn at(&self, i: usize) -> (usize, usize) {
        self.pairs
            .get(i)
            .map(|p| (p.0 as usize, p.1 as usize))
            .unwrap_or((0, 0))
    }

    /// Total characters of all the parts of the document.
    pub fn total_cp(&self) -> i64 {
        let parts = self.ccp_text
            + self.ccp_ftn
            + self.ccp_hdd
            + self.ccp_atn
            + self.ccp_edn
            + self.ccp_txbx
            + self.ccp_hdr_txbx;
        // One more paragraph mark closes the last non-empty part.
        parts + i64::from(parts > self.ccp_text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stream with a block of `csw` short words, `cslw` long words (the
    /// lengths of the parts of the text from the fourth) and `cb` pairs.
    fn stream(flags: u16, cslw: u16, ccp: [u32; 3], pairs: &[(u32, u32)]) -> Vec<u8> {
        let mut d = vec![0u8; 32];
        d[..2].copy_from_slice(&W_IDENT.to_le_bytes());
        d[2..4].copy_from_slice(&0x00C1u16.to_le_bytes());
        d[FLAGS_AT..FLAGS_AT + 2].copy_from_slice(&flags.to_le_bytes());
        d.extend_from_slice(&[0, 0]);
        d.extend_from_slice(&cslw.to_le_bytes());
        let mut lw = vec![0u8; usize::from(cslw) * 4];
        for (i, v) in ccp.iter().enumerate() {
            lw[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
        }
        d.extend(lw);
        d.extend_from_slice(&(pairs.len() as u16).to_le_bytes());
        for (fc, lcb) in pairs {
            d.extend_from_slice(&fc.to_le_bytes());
            d.extend_from_slice(&lcb.to_le_bytes());
        }
        d.resize(d.len().max(MIN_LEN), 0);
        d
    }

    #[test]
    fn the_flags_and_the_lengths_of_the_text_are_read() {
        let d = stream(ENCRYPTED | WHICH_TABLE, 22, [10, 20, 30], &[(1, 2), (3, 4)]);
        let f = Fib::read(&d).unwrap();
        assert_eq!(f.n_fib, 0xC1);
        assert!(f.encrypted && f.which_table);
        assert_eq!((f.ccp_text, f.ccp_ftn, f.ccp_hdd), (10, 20, 30));
        assert_eq!(f.pairs, [(1, 2), (3, 4)]);
        assert_eq!((f.at(1), f.at(9)), ((3, 4), (0, 0)));
        // A negative length reads as 0; the last non-empty part has a mark.
        assert_eq!(f.total_cp(), 61);
        let f = Fib::read(&stream(0, 22, [u32::MAX, 0, 0], &[])).unwrap();
        assert_eq!((f.ccp_text, f.total_cp()), (0, 0));
        assert!(!f.encrypted && !f.which_table);
    }

    #[test]
    fn what_is_not_a_block_is_refused() {
        assert_eq!(Fib::read(&[0; 153]).err(), Some(Error::TooShort));
        assert_eq!(Fib::read(&[0; 200]).err(), Some(Error::NotWord(0)));
        assert_eq!(
            Fib::read(&stream(0, 14, [0; 3], &[])).err(),
            Some(Error::Cut)
        );
    }

    /// The scan asks the flags of the start of a stream, whatever it holds
    /// after them.
    #[test]
    fn the_flags_are_read_from_a_stream_too_short_for_a_block() {
        let mut head = vec![0u8; 12];
        assert!(!is_encrypted(&head));
        head[10] = 0;
        head[11] = 1;
        assert!(is_encrypted(&head));
        assert_eq!(flags(&head[..11]), None);
        assert!(!is_encrypted(&head[..11]));
    }
}
