//! The BIFF record stream: a compound file's "Workbook" or "Book" stream, or
//! a bare BIFF stream, as records, with the payload of the CONTINUE records
//! of the records that are continued joined to them.

use crate::bytes::{u16_at, u32_at};
use std::borrow::Cow;

pub struct Rec<'a> {
    pub id: u16,
    /// Offset of the record header in the stream (BOUNDSHEET points there).
    pub pos: usize,
    /// Borrowed from the stream unless CONTINUE records were joined to it.
    pub data: Cow<'a, [u8]>,
    /// Offsets in `data` where a CONTINUE record's payload starts.
    pub breaks: Vec<usize>,
}

pub const CONTINUE: u16 = 0x003C;
const MSODRAWINGGROUP: u16 = 0x00EB;
/// The BOF record of BIFF8 and BIFF5, BIFF4, BIFF3 and BIFF2.
pub const BOF_IDS: [u16; 4] = [0x0809, 0x0409, 0x0209, 0x0009];

/// Records whose CONTINUE records carry the rest of their payload.
fn continued(id: u16) -> bool {
    matches!(
        id,
        0x00FC // SST
            | 0x01B6 // TXO
            | MSODRAWINGGROUP
            | 0x00EC // MSODRAWING
            | 0x0018 // NAME
            | 0x0006 // FORMULA
            | 0x0221 // ARRAY
            | 0x04BC // SHRFMLA
            | 0x01B8 // HLINK
            | 0x01BE // DV
            | 0x01B1 // CF
            | 0x087A // CF12
            | 0x0023 // EXTERNNAME
            | 0x0017 // EXTERNSHEET
            | 0x01AE // SUPBOOK
            | 0x0207 // STRING
    )
}

/// The records of `stream`, read as they are asked for: a stream of
/// four-byte records costs nothing until a reader keeps them. A record cut
/// short by the end of the stream keeps what is there.
pub fn records(stream: &[u8]) -> Records<'_> {
    Records { stream, p: 0 }
}

pub struct Records<'a> {
    stream: &'a [u8],
    p: usize,
}

impl Records<'_> {
    /// The header at `p`: (id, payload range), the payload cut at the end of the stream.
    fn header(&self, p: usize) -> Option<(u16, std::ops::Range<usize>)> {
        if p + 4 > self.stream.len() {
            return None;
        }
        let len = u16_at(self.stream, p + 2) as usize;
        Some((
            u16_at(self.stream, p),
            p + 4..(p + 4 + len).min(self.stream.len()),
        ))
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Rec<'a>;

    fn next(&mut self) -> Option<Rec<'a>> {
        let (id, range) = self.header(self.p)?;
        let pos = self.p;
        self.p = range.end;
        let mut data = Cow::Borrowed(&self.stream[range]);
        let mut breaks = vec![];
        if continued(id) {
            while let Some((next, more)) = self.header(self.p) {
                // [MS-XLS] Appendix A, note 6: Excel can repeat MsoDrawingGroup
                // in place of the first Continue. Only join an unfinished
                // OfficeArtDggContainer (8-byte header, then recLen bytes).
                let repeated = next == MSODRAWINGGROUP
                    && id == MSODRAWINGGROUP
                    && breaks.is_empty()
                    && data.len() >= 8
                    && u16_at(&data, 2) == 0xF000
                    && (u32_at(&data, 4) as usize) > data.len() - 8;
                if next != CONTINUE && !repeated {
                    break;
                }
                breaks.push(data.len());
                data.to_mut().extend_from_slice(&self.stream[more.clone()]);
                self.p = more.end;
            }
        }
        Some(Rec {
            id,
            pos,
            data,
            breaks,
        })
    }
}

/// The offset of the FILEPASS record of a workbook stream, if it has one: it
/// follows the opening BOF.
pub fn filepass_at(stream: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    // BOF, then FILEPASS where it is written; a few records are looked at in
    // case a writer put something between.
    for _ in 0..8 {
        if p + 4 > stream.len() {
            return None;
        }
        if u16_at(stream, p) == FILEPASS {
            return Some(p);
        }
        p += 4 + usize::from(u16_at(stream, p + 2));
    }
    None
}

/// The record that says the rest of the workbook is encrypted.
pub const FILEPASS: u16 = 0x002F;

/// BIFF version of a BOF record: 2, 3, 4, 5 or 8 (0 for no BOF).
pub fn bof_version(rec: &Rec) -> u8 {
    match rec.id {
        0x0009 => 2,
        0x0209 => 3,
        0x0409 => 4,
        0x0809 => match u16_at(&rec.data, 0) {
            0x0600 => 8,
            0x0500 | 0x0400 | 0x0300 | 0x0200 => 5,
            // Writers that leave the version out or write garbage: by length.
            _ if rec.data.len() >= 16 => 8,
            _ => 5,
        },
        _ => 0,
    }
}

/// BOF substream type: 0x05 globals, 0x10 worksheet, 0x20 chart, 0x40 macro
/// sheet, 0x100 workspace. BIFF2 to BIFF4 keep it at the same place.
pub fn bof_type(rec: &Rec) -> u16 {
    u16_at(&rec.data, 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(id: u16, body: &[u8]) -> Vec<u8> {
        let mut v = id.to_le_bytes().to_vec();
        v.extend((body.len() as u16).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn continue_records_are_joined_to_the_records_that_take_them() {
        let mut s = rec(0x0006, b"ab");
        s.extend(rec(CONTINUE, b"cd"));
        s.extend(rec(0x0203, b"ef"));
        // A CONTINUE after a record that is not continued stands alone.
        s.extend(rec(CONTINUE, b"gh"));
        let r: Vec<_> = records(&s).collect();
        assert_eq!(r.len(), 3);
        assert_eq!(
            (r[0].data.as_ref(), r[0].breaks.as_slice()),
            (&b"abcd"[..], &[2][..])
        );
        assert!(matches!(r[1].data, Cow::Borrowed(_)));
        assert_eq!(r[2].id, CONTINUE);
    }

    // Excel 可用第二个绘图组记录代替首个续段，完整的相邻绘图组应保持独立。
    #[test]
    fn drawing_group_can_repeat_its_id_for_the_first_continuation() {
        let group = b"\x0f\x00\x00\xf0\x06\x00\x00\x00abcdef";
        let mut s = rec(0x00EB, &group[..10]);
        s.extend(rec(0x00EB, b"cd"));
        s.extend(rec(CONTINUE, b"ef"));
        let next = s.len();
        s.extend(rec(0x00EB, group));
        s.extend(rec(0x00EB, group));
        let r: Vec<_> = records(&s).collect();
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].data.as_ref(), group);
        assert_eq!(r[0].breaks, [10, 12]);
        assert_eq!(r[1].pos, next);
        assert!(matches!(r[1].data, Cow::Borrowed(_)));
    }

    #[test]
    fn the_filepass_record_follows_the_bof_within_a_few_records() {
        let mut s = rec(0x0809, &[0; 16]);
        s.extend(rec(FILEPASS, b"pw"));
        assert_eq!(filepass_at(&s), Some(20));
        let mut late = rec(0x0809, &[0; 16]);
        for _ in 0..6 {
            late.extend(rec(0x0042, b"x"));
        }
        late.extend(rec(FILEPASS, b"pw"));
        assert_eq!(filepass_at(&late), Some(20 + 6 * 5));
        // Past the eighth record, or at the end of the stream, there is none.
        let mut far = late.clone();
        far.splice(20..20, rec(0x0042, b"x"));
        assert_eq!(filepass_at(&far), None);
        assert_eq!(filepass_at(&s[..22]), None);
        assert_eq!(filepass_at(&[]), None);
    }

    #[test]
    fn a_record_cut_short_keeps_what_is_there() {
        let mut s = rec(0x0203, b"abcd");
        s.truncate(s.len() - 2);
        let r: Vec<_> = records(&s).collect();
        assert_eq!(r[0].data.as_ref(), b"ab");
    }
}
