//! The directories of a TIFF-structured file (TIFF 6.0, the DNG specification,
//! Exif), read for the tags that locate a picture, and a directory given as a
//! TIFF file of its own.
//!
//! Every offset and count is checked against the source, and a table is read
//! only as far as the caller lets it hold ([`Walk::new`]'s `cap`). The number
//! of directories is not capped here: [`Walk`] yields them one at a time, and
//! whoever asks for them counts them. A directory is read once.

use std::borrow::Cow;
use std::collections::BTreeSet;

use crate::source::ByteSource;

/// The byte order and first directory of a TIFF-structured file.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub le: bool,
    /// 42 in a TIFF; the variants Olympus and Panasonic put there.
    pub magic: u16,
    pub first_ifd: usize,
}

/// Reads at offsets counted from `base` (where the TIFF header is), in the
/// byte order the header names.
#[derive(Clone, Copy)]
pub struct Rd<'a> {
    pub src: &'a dyn ByteSource,
    pub base: usize,
    pub le: bool,
}

impl<'a> Rd<'a> {
    /// `n` bytes at `at`, all of them or none.
    pub fn bytes(&self, at: usize, n: usize) -> Option<Cow<'a, [u8]>> {
        let from = self.base.checked_add(at)?;
        from.checked_add(n).filter(|&end| end <= self.src.len())?;
        let w = self.src.window(from, n);
        (w.len() == n).then_some(w)
    }

    pub fn u16(&self, at: usize) -> Option<u16> {
        let b: [u8; 2] = self.bytes(at, 2)?.as_ref().try_into().ok()?;
        Some(if self.le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        })
    }

    pub fn u32(&self, at: usize) -> Option<u32> {
        let b: [u8; 4] = self.bytes(at, 4)?.as_ref().try_into().ok()?;
        Some(if self.le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    }
}

/// The header at `base` of `src`, whatever the magic number: the caller says
/// which are accepted.
pub fn header(src: &dyn ByteSource, base: usize) -> Option<Header> {
    let head = src.window(base, 8);
    let head: &[u8; 8] = head.as_ref().try_into().ok()?;
    let le = match &head[..2] {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let two = |b: [u8; 2]| {
        if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let four = |b: [u8; 4]| {
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    Some(Header {
        le,
        magic: two([head[2], head[3]]),
        first_ifd: four([head[4], head[5], head[6], head[7]]) as usize,
    })
}

/// A directory read for the values of its entries, whatever their tags (the
/// tags that locate a picture are [`Ifd`]'s).
pub struct Dir<'a> {
    rd: Rd<'a>,
    table: Cow<'a, [u8]>,
    /// Where the table is, counted from the header.
    table_at: usize,
    /// The most bytes a value may hold.
    cap: usize,
}

impl<'a> Dir<'a> {
    /// The directory at `at`, counted from `base` where the TIFF header is. A
    /// value of more than `cap` bytes is not read.
    pub fn open(
        src: &'a dyn ByteSource,
        base: usize,
        le: bool,
        at: usize,
        cap: usize,
    ) -> Option<Dir<'a>> {
        let rd = Rd { src, base, le };
        let n = usize::from(rd.u16(at)?);
        let table_at = at.checked_add(2)?;
        let table = rd.bytes(table_at, n * 12)?;
        Some(Dir {
            rd,
            table,
            table_at,
            cap,
        })
    }

    /// The entry of `tag`, with its value.
    pub fn get(&self, tag: u16) -> Option<Val<'a>> {
        let le = self.rd.le;
        let (k, e) = self
            .table
            .as_chunks::<12>()
            .0
            .iter()
            .enumerate()
            .find(|(_, e)| num16(e[0], e[1], le) == tag)?;
        let entry = Entry {
            tag,
            typ: num16(e[2], e[3], le),
            count: num32([e[4], e[5], e[6], e[7]], le),
            field: self.table_at + k * 12 + 8,
        };
        let bytes = entry.bytes(&self.rd, self.cap)?;
        let at = if bytes.len() <= 4 {
            entry.field
        } else {
            self.rd.u32(entry.field)? as usize
        };
        Some(Val {
            typ: entry.typ,
            count: usize::try_from(entry.count).ok()?,
            bytes,
            at,
            le,
        })
    }
}

fn num16(a: u8, b: u8, le: bool) -> u16 {
    if le {
        u16::from_le_bytes([a, b])
    } else {
        u16::from_be_bytes([a, b])
    }
}

fn num32(b: [u8; 4], le: bool) -> u32 {
    if le {
        u32::from_le_bytes(b)
    } else {
        u32::from_be_bytes(b)
    }
}

/// The value of one entry.
#[derive(Clone)]
pub struct Val<'a> {
    typ: u16,
    pub count: usize,
    pub bytes: Cow<'a, [u8]>,
    /// Where the bytes are, counted from the header.
    pub at: usize,
    le: bool,
}

impl Val<'_> {
    /// The number `i`, whatever the type: an integer, a rational as its
    /// quotient, a float. `None` past the count, or for a text, or a rational
    /// with a zero denominator.
    pub fn f(&self, i: usize) -> Option<f64> {
        if i >= self.count {
            return None;
        }
        let le = self.le;
        let b = &self.bytes;
        let w = |n: usize| b.get(i * n..(i + 1) * n);
        let pair = |signed: bool| {
            let w = w(8)?;
            let (n, d) = (
                num32([w[0], w[1], w[2], w[3]], le),
                num32([w[4], w[5], w[6], w[7]], le),
            );
            let (n, d) = if signed {
                (f64::from(n as i32), f64::from(d as i32))
            } else {
                (f64::from(n), f64::from(d))
            };
            (d != 0.0).then_some(n / d)
        };
        let short = || w(2).map(|w| num16(w[0], w[1], le));
        let long = || w(4).map(|w| num32([w[0], w[1], w[2], w[3]], le));
        match self.typ {
            1 | 7 => Some(f64::from(*b.get(i)?)),
            6 => Some(f64::from(*b.get(i)? as i8)),
            3 => short().map(f64::from),
            8 => short().map(|v| f64::from(v as i16)),
            4 | 13 => long().map(f64::from),
            9 => long().map(|v| f64::from(v as i32)),
            5 => pair(false),
            10 => pair(true),
            11 => {
                let v = f32::from_bits(long()?);
                v.is_finite().then(|| f64::from(v))
            }
            12 => {
                let w: [u8; 8] = w(8)?.try_into().ok()?;
                let v = if le {
                    f64::from_le_bytes(w)
                } else {
                    f64::from_be_bytes(w)
                };
                v.is_finite().then_some(v)
            }
            _ => None,
        }
    }

    /// The integer number `i` (rounded, as a rational or float gives it).
    pub fn u(&self, i: usize) -> Option<u32> {
        let v = self.f(i)?;
        (0.0..=f64::from(u32::MAX)).contains(&v).then_some(v as u32)
    }

    /// The 16-bit number at byte `at` of the value, in the file's byte order.
    pub fn u16_at(&self, at: usize) -> Option<u16> {
        let w = self.bytes.get(at..at.checked_add(2)?)?;
        Some(num16(w[0], w[1], self.le))
    }

    /// The first `n` numbers, all of them or none (a short value, or one with a
    /// zero denominator, gives none).
    pub fn floats(&self, n: usize) -> Option<Vec<f64>> {
        (self.count >= n).then_some(())?;
        (0..n).map(|i| self.f(i)).collect()
    }

    /// All the numbers, if there are at most `max`.
    pub fn all_floats(&self, max: usize) -> Option<Vec<f64>> {
        if self.count > max {
            return None;
        }
        self.floats(self.count)
    }

    /// All the integers, if there are at most `max`.
    pub fn all_ints(&self, max: usize) -> Option<Vec<u32>> {
        if self.count > max {
            return None;
        }
        (0..self.count).map(|i| self.u(i)).collect()
    }

    /// The value as text, up to the first NUL.
    pub fn text(&self) -> Cow<'_, str> {
        let end = self
            .bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.bytes.len());
        String::from_utf8_lossy(&self.bytes[..end])
    }
}

/// The tags the readers use. Others are skipped.
pub mod tag {
    pub const SUBFILE_TYPE: u16 = 0xFE;
    pub const WIDTH: u16 = 0x100;
    pub const HEIGHT: u16 = 0x101;
    pub const BITS: u16 = 0x102;
    pub const COMPRESSION: u16 = 0x103;
    pub const PHOTOMETRIC: u16 = 0x106;
    pub const MAKE: u16 = 0x10F;
    pub const STRIP_OFFSETS: u16 = 0x111;
    pub const ORIENTATION: u16 = 0x112;
    pub const SAMPLES: u16 = 0x115;
    pub const STRIP_COUNTS: u16 = 0x117;
    pub const PLANAR: u16 = 0x11C;
    pub const SUB_IFDS: u16 = 0x14A;
    pub const TILE_OFFSETS: u16 = 0x144;
    pub const TILE_COUNTS: u16 = 0x145;
    pub const JPEG_OFFSET: u16 = 0x201;
    pub const JPEG_LENGTH: u16 = 0x202;
    /// The multi-picture index's table of pictures (CIPA DC-007).
    pub const MP_ENTRY: u16 = 0xB002;
    pub const CFA_REPEAT_DIM: u16 = 0x828D;
    pub const CFA_PATTERN: u16 = 0x828E;
    pub const EXIF_IFD: u16 = 0x8769;
    pub const DNG_VERSION: u16 = 0xC612;
    pub const DNG_PRIVATE_DATA: u16 = 0xC634;
}

/// Bytes of the Make string kept: enough for a maker's name.
const MAKE_BYTES: usize = 32;

/// One directory, with the tags that matter.
#[derive(Clone, Debug, Default)]
pub struct Ifd {
    /// Where the directory is, and how many entries it has.
    pub at: usize,
    pub entries: usize,
    pub subfile_type: Option<u32>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub bits: Vec<u32>,
    pub compression: Option<u32>,
    pub photometric: Option<u32>,
    pub samples: Option<u32>,
    pub planar: Option<u32>,
    pub orientation: Option<u32>,
    /// Strips or tiles: offset and byte count of each.
    pub chunks: Vec<(u32, u32)>,
    /// The strips or tiles of this directory could not be listed.
    pub chunks_lost: bool,
    pub tiled: bool,
    /// The next directory of the chain, 0 for none.
    pub next: u32,
    /// Where the MP Entry table of a multi-picture index is (offset from the
    /// header, size in bytes).
    pub mp_entries: Option<(usize, usize)>,
    /// JPEGInterchangeFormat and its length.
    pub jpeg: Option<(u32, u32)>,
    /// The first bytes of the Make string.
    pub make: Vec<u8>,
    /// Holds a colour filter array tag or the DNG version.
    pub cfa: bool,
    pub dng: bool,
    /// DNGPrivateData, which Sony also writes in its ARW and SR2 files.
    pub private_data: bool,
    /// Has a SubIFDs tag.
    pub sub_ifds: bool,
}

/// Where the value of an entry is: inline in the entry, or at an offset.
struct Entry {
    tag: u16,
    typ: u16,
    count: u32,
    /// Offset of the entry's four value bytes.
    field: usize,
}

fn type_size(typ: u16) -> Option<usize> {
    Some(match typ {
        1 | 2 | 6 | 7 => 1,
        3 | 8 => 2,
        4 | 9 | 11 | 13 => 4,
        5 | 10 | 12 | 16 => 8,
        _ => return None,
    })
}

impl Entry {
    /// The value's size in bytes.
    fn size(&self) -> Option<usize> {
        type_size(self.typ)?.checked_mul(usize::try_from(self.count).ok()?)
    }

    /// The value bytes, if they lie inside the source and are at most `cap`.
    fn bytes<'a>(&self, rd: &Rd<'a>, cap: usize) -> Option<Cow<'a, [u8]>> {
        let size = self.size().filter(|&s| s <= cap)?;
        let at = if size <= 4 {
            self.field
        } else {
            rd.u32(self.field)? as usize
        };
        rd.bytes(at, size)
    }

    /// The first `n` bytes of the value, or all of it if it is shorter.
    fn head(&self, rd: &Rd<'_>, n: usize) -> Option<Vec<u8>> {
        let size = self.size()?;
        let at = if size <= 4 {
            self.field
        } else {
            rd.u32(self.field)? as usize
        };
        Some(rd.bytes(at, size.min(n))?.into_owned())
    }

    /// The integers of a BYTE, SHORT or LONG entry; `None` when it holds more
    /// than `cap` bytes or is of another type.
    fn ints(&self, rd: &Rd<'_>, cap: usize) -> Option<Vec<u32>> {
        // Before the bytes are read, which no one counts when they are refused.
        if !matches!(self.typ, 1 | 3 | 4 | 13) {
            return None;
        }
        let b = self.bytes(rd, cap)?;
        let le = rd.le;
        Some(match self.typ {
            1 => b.iter().map(|&v| u32::from(v)).collect(),
            3 => b
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| {
                    u32::from(if le {
                        u16::from_le_bytes(c)
                    } else {
                        u16::from_be_bytes(c)
                    })
                })
                .collect(),
            4 | 13 => b
                .as_chunks::<4>()
                .0
                .iter()
                .map(|&c| {
                    if le {
                        u32::from_le_bytes(c)
                    } else {
                        u32::from_be_bytes(c)
                    }
                })
                .collect(),
            _ => return None,
        })
    }

    fn int(&self, rd: &Rd<'_>) -> Option<u32> {
        if self.count != 1 {
            return None;
        }
        self.ints(rd, 4)?.first().copied()
    }
}

/// What reading a directory gave: its tags, the offset of the next directory
/// and the SubIFD and Exif directories it points to.
struct Read {
    ifd: Ifd,
    next: u32,
    pointers: Vec<usize>,
}

/// One directory at `at`. `held` counts the bytes of the tables the
/// directories read so far hold; a table that would take it past `cap` is lost
/// (for strips, `chunks_lost`) rather than read.
fn read_ifd(rd: &Rd<'_>, at: usize, held: &mut usize, cap: usize) -> Option<Read> {
    let count = usize::from(rd.u16(at)?);
    let entries_at = at.checked_add(2)?;
    // An entry table past the end of the data is as unreadable as any other.
    let table = rd.bytes(entries_at, count * 12)?;
    let next = rd.u32(entries_at + count * 12).unwrap_or(0);
    let mut ifd = Ifd {
        at,
        entries: count,
        next,
        ..Ifd::default()
    };
    let mut pointers = Vec::new();
    let (mut offsets, mut counts): (Option<Vec<u32>>, Option<Vec<u32>>) = (None, None);
    let (mut tile_offsets, mut tile_counts): (Option<Vec<u32>>, Option<Vec<u32>>) = (None, None);
    let (mut jpeg_offset, mut jpeg_length) = (None, None);
    let le = rd.le;
    let two = |b: &[u8]| {
        let b = [b[0], b[1]];
        if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let four = |b: &[u8]| {
        let b = [b[0], b[1], b[2], b[3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    // A table is read when it fits what is left to hold.
    let table_of = |entry: &Entry, held: &mut usize| -> Option<Vec<u32>> {
        let left = cap.saturating_sub(*held);
        let v = entry.ints(rd, left)?;
        *held += v.len() * 4;
        Some(v)
    };
    for (k, e) in table.as_chunks::<12>().0.iter().enumerate() {
        let entry = Entry {
            tag: two(&e[0..2]),
            typ: two(&e[2..4]),
            count: four(&e[4..8]),
            field: entries_at + k * 12 + 8,
        };
        match entry.tag {
            tag::SUBFILE_TYPE => ifd.subfile_type = entry.int(rd),
            tag::WIDTH => ifd.width = entry.int(rd),
            tag::HEIGHT => ifd.height = entry.int(rd),
            tag::BITS => ifd.bits = entry.ints(rd, 32).unwrap_or_default(),
            tag::COMPRESSION => ifd.compression = entry.int(rd),
            tag::PHOTOMETRIC => ifd.photometric = entry.int(rd),
            tag::SAMPLES => ifd.samples = entry.int(rd),
            tag::PLANAR => ifd.planar = entry.int(rd),
            tag::ORIENTATION => ifd.orientation = entry.int(rd),
            tag::MAKE => {
                if entry.typ == 2 {
                    ifd.make = entry.head(rd, MAKE_BYTES).unwrap_or_default();
                }
            }
            tag::STRIP_OFFSETS => {
                offsets = table_of(&entry, held);
                ifd.chunks_lost |= offsets.is_none();
            }
            tag::STRIP_COUNTS => {
                counts = table_of(&entry, held);
                ifd.chunks_lost |= counts.is_none();
            }
            tag::TILE_OFFSETS => {
                ifd.tiled = true;
                tile_offsets = table_of(&entry, held);
                ifd.chunks_lost |= tile_offsets.is_none();
            }
            tag::TILE_COUNTS => {
                tile_counts = table_of(&entry, held);
                ifd.chunks_lost |= tile_counts.is_none();
            }
            tag::MP_ENTRY => {
                if let Some(size) = entry.size() {
                    let at = if size <= 4 {
                        Some(entry.field)
                    } else {
                        rd.u32(entry.field).map(|a| a as usize)
                    };
                    ifd.mp_entries = at.map(|a| (a, size));
                }
            }
            tag::JPEG_OFFSET => jpeg_offset = entry.int(rd),
            tag::JPEG_LENGTH => jpeg_length = entry.int(rd),
            tag::CFA_REPEAT_DIM | tag::CFA_PATTERN => ifd.cfa = true,
            tag::DNG_VERSION => ifd.dng = true,
            tag::DNG_PRIVATE_DATA => ifd.private_data = true,
            tag::SUB_IFDS => {
                ifd.sub_ifds = true;
                if let Some(v) = table_of(&entry, held) {
                    pointers.extend(v.into_iter().map(|p| p as usize));
                }
            }
            tag::EXIF_IFD => {
                if let Some(p) = entry.int(rd) {
                    pointers.push(p as usize);
                }
            }
            _ => {}
        }
    }
    ifd.jpeg = jpeg_offset.zip(jpeg_length);
    let (offsets, counts) = if ifd.tiled {
        (tile_offsets, tile_counts)
    } else {
        (offsets, counts)
    };
    match (offsets, counts) {
        (Some(o), Some(c)) if o.len() == c.len() => ifd.chunks = o.into_iter().zip(c).collect(),
        // A single strip may leave its length out.
        (Some(o), None) if o.len() == 1 && !ifd.tiled => ifd.chunks = vec![(o[0], 0)],
        (None, None) => {}
        _ => ifd.chunks_lost = true,
    }
    Some(Read {
        ifd,
        next,
        pointers,
    })
}

/// The directories of a TIFF-structured file, one at a time: the first
/// first, the chain after each before what hangs off it (SubIFDs, Exif). A
/// directory that cannot be read ends its own branch only, and one is read
/// once.
pub struct Walk<'a> {
    rd: Rd<'a>,
    todo: Vec<usize>,
    seen: BTreeSet<usize>,
    held: usize,
    cap: usize,
    /// Bytes of directories and of their tables read so far.
    pub examined: u64,
    /// Tables that were not read because they were over what was left of `cap`.
    pub lost: u64,
}

impl<'a> Walk<'a> {
    /// The directories of the TIFF structure at `base` in `src`, holding at
    /// most `cap` bytes of tables (strips, SubIFD pointers) in all.
    pub fn new(src: &'a dyn ByteSource, base: usize, cap: usize) -> Option<(Header, Self)> {
        let header = header(src, base)?;
        let rd = Rd {
            src,
            base,
            le: header.le,
        };
        Some((
            header,
            Walk {
                rd,
                todo: vec![header.first_ifd],
                seen: BTreeSet::new(),
                held: 0,
                cap,
                examined: 0,
                lost: 0,
            },
        ))
    }

    pub fn reader(&self) -> Rd<'a> {
        self.rd
    }
}

impl Iterator for Walk<'_> {
    type Item = Ifd;

    fn next(&mut self) -> Option<Ifd> {
        while let Some(at) = self.todo.pop() {
            if self.seen.contains(&at) {
                continue;
            }
            let held = self.held;
            let Some(read) = read_ifd(&self.rd, at, &mut self.held, self.cap) else {
                continue;
            };
            self.seen.insert(at);
            self.examined += 6 + 12 * read.ifd.entries as u64 + (self.held - held) as u64;
            self.lost += u64::from(read.ifd.chunks_lost);
            // Pushed in reverse: the next directory of the chain is read
            // before what hangs off this one.
            for p in read.pointers.into_iter().rev() {
                self.todo.push(p);
            }
            if read.next != 0 {
                self.todo.push(read.next as usize);
            }
            return Some(read.ifd);
        }
        None
    }
}

/// The orientation (1 to 8) in the first directory of the TIFF structure
/// at `base`.
pub fn orientation(src: &dyn ByteSource, base: usize) -> Option<u8> {
    let h = header(src, base)?;
    if h.magic != 42 {
        return None;
    }
    let rd = Rd {
        src,
        base,
        le: h.le,
    };
    // One directory: the tables it holds are of no use here.
    let read = read_ifd(&rd, h.first_ifd, &mut 0, 0)?;
    read.ifd
        .orientation
        .and_then(|o| u8::try_from(o).ok())
        .filter(|o| (1..=8).contains(o))
}

/// Tags a picture's decoder reads, which a directory given as a file of its
/// own keeps. The strip and tile tables are written anew.
const KEPT: [u16; 22] = [
    0x100, 0x101, 0x102, 0x103, 0x106, 0x10A, 0x112, 0x115, 0x116, 0x11C, 0x122, 0x13D, 0x140,
    0x142, 0x143, 0x152, 0x153, 0x15B, 0x211, 0x212, 0x213, 0x214,
];

/// A directory given as a TIFF file: `head`, then `parts` of the source, laid
/// end to end.
pub struct Page {
    pub head: Vec<u8>,
    /// `(from, to)` in the source: the strips or tiles, in order.
    pub parts: Vec<(usize, usize)>,
}

impl Page {
    /// The bytes of the file.
    pub fn len(&self) -> u64 {
        self.head.len() as u64 + self.parts.iter().map(|&(a, b)| (b - a) as u64).sum::<u64>()
    }
}

/// The directory `ifd` as a TIFF file of its own, in the byte order of the
/// file it is in: the tags a decoder reads, the strips or tiles it lists
/// (what lies past the end of the source is left out), and no next directory.
/// `None` when the directory lists none, or its offsets would pass 4 GiB.
pub fn page(rd: &Rd<'_>, ifd: &Ifd, cap: usize) -> Option<Page> {
    if ifd.chunks.is_empty() || ifd.chunks_lost {
        return None;
    }
    let table = rd.bytes(ifd.at + 2, ifd.entries * 12)?;
    let le = rd.le;
    let two = |b: &[u8]| {
        let b = [b[0], b[1]];
        if le {
            u16::from_le_bytes(b)
        } else {
            u16::from_be_bytes(b)
        }
    };
    let four = |b: &[u8]| {
        let b = [b[0], b[1], b[2], b[3]];
        if le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let put16 = |v: u16| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    let put32 = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
    // (tag, type, count, value bytes), by tag.
    let mut kept: Vec<(u16, u16, u32, Vec<u8>)> = Vec::new();
    let mut held = 0usize;
    for (k, e) in table.as_chunks::<12>().0.iter().enumerate() {
        let entry = Entry {
            tag: two(&e[0..2]),
            typ: two(&e[2..4]),
            count: four(&e[4..8]),
            field: ifd.at + 2 + k * 12 + 8,
        };
        if !KEPT.contains(&entry.tag) || kept.iter().any(|k| k.0 == entry.tag) {
            continue;
        }
        let Some(value) = entry.bytes(rd, cap.saturating_sub(held)) else {
            continue;
        };
        held += value.len();
        kept.push((entry.tag, entry.typ, entry.count, value.into_owned()));
    }
    let (offsets_tag, counts_tag) = if ifd.tiled {
        (tag::TILE_OFFSETS, tag::TILE_COUNTS)
    } else {
        (tag::STRIP_OFFSETS, tag::STRIP_COUNTS)
    };
    // The strips as ranges of the source; one that leaves out its length
    // takes the rest of the source.
    let end = rd.src.len();
    let mut parts = Vec::with_capacity(ifd.chunks.len());
    let mut lens = Vec::with_capacity(ifd.chunks.len());
    for &(at, len) in &ifd.chunks {
        let from = rd.base.checked_add(at as usize)?.min(end);
        let to = if len == 0 {
            end
        } else {
            from.saturating_add(len as usize).min(end)
        };
        parts.push((from, to));
        lens.push((to - from) as u64);
    }
    let n = parts.len();
    let ifd_len = 2 + 12 * (kept.len() + 2) + 4;
    let extra_at = 8 + ifd_len;
    // Values that do not fit their entry, then the two tables if they have
    // more than one strip.
    let mut extra: Vec<u8> = Vec::new();
    let mut entries: Vec<(u16, u16, u32, [u8; 4])> = Vec::new();
    for (tag, typ, count, value) in &kept {
        let mut field = [0u8; 4];
        if value.len() <= 4 {
            field[..value.len()].copy_from_slice(value);
        } else {
            field = put32(u32::try_from(extra_at + extra.len()).ok()?);
            extra.extend_from_slice(value);
            if extra.len() % 2 == 1 {
                extra.push(0);
            }
        }
        entries.push((*tag, *typ, *count, field));
    }
    let tables = if n > 1 { 8 * n } else { 0 };
    let data_at = extra_at.checked_add(extra.len())?.checked_add(tables)?;
    let mut at = data_at as u64;
    let mut starts = Vec::with_capacity(n);
    for &len in &lens {
        starts.push(u32::try_from(at).ok()?);
        at += len;
    }
    u32::try_from(at).ok()?;
    let count = u32::try_from(n).ok()?;
    if n == 1 {
        entries.push((offsets_tag, 4, 1, put32(starts[0])));
        entries.push((counts_tag, 4, 1, put32(u32::try_from(lens[0]).ok()?)));
    } else {
        let offsets_at = extra_at + extra.len();
        entries.push((
            offsets_tag,
            4,
            count,
            put32(u32::try_from(offsets_at).ok()?),
        ));
        entries.push((
            counts_tag,
            4,
            count,
            put32(u32::try_from(offsets_at + 4 * n).ok()?),
        ));
        for s in &starts {
            extra.extend_from_slice(&put32(*s));
        }
        for &len in &lens {
            extra.extend_from_slice(&put32(u32::try_from(len).ok()?));
        }
    }
    entries.sort_by_key(|e| e.0);
    let mut head = Vec::with_capacity(data_at);
    head.extend_from_slice(if le { b"II" } else { b"MM" });
    head.extend_from_slice(&put16(42));
    head.extend_from_slice(&put32(8));
    head.extend_from_slice(&put16(u16::try_from(entries.len()).ok()?));
    for (tag, typ, count, field) in &entries {
        head.extend_from_slice(&put16(*tag));
        head.extend_from_slice(&put16(*typ));
        head.extend_from_slice(&put32(*count));
        head.extend_from_slice(field);
    }
    head.extend_from_slice(&put32(0));
    head.extend_from_slice(&extra);
    debug_assert_eq!(head.len(), data_at);
    Some(Page { head, parts })
}
