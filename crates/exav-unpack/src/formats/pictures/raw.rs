//! Camera RAW files, and the pictures they carry.
//!
//! A RAW file holds the sensor data and, next to it, JPEG previews of several
//! sizes, sometimes an uncompressed RGB one. [`scan`], [`classify`] and
//! [`pictures`] find them; the sensor data is not a picture and is not read.
//!
//! The families it reads, detected from the bytes (never the name):
//!
//! - TIFF-structured: Adobe DNG (and the Leica, Ricoh, Pentax, GoPro and
//!   phone files that are DNG), Canon CR2, Phase One IIQ, Olympus ORF
//!   (`IIRO`, `IIRS`, `MMOR`), Panasonic RW2, RAW and RWL (`IIU\0`), and
//!   every other TIFF/EP file that holds a colour filter array or one of the
//!   makers' own compressions: Nikon NEF and NRW, Sony ARW, SR2 and SRF,
//!   Pentax PEF, Samsung SRW, Hasselblad 3FR, Kodak, Epson, Mamiya, Leaf.
//! - Canon CR3 (an ISO base media file with the `crx ` brand), Fujifilm RAF,
//!   Sigma X3F, Canon CRW, Minolta MRW.
//!
//! A plain TIFF is not one of them: [`classify`] says `None`.
//!
//! The previews of a TIFF-structured file are listed by the tags TIFF 6.0
//! and the DNG specification define for them (JPEGInterchangeFormat, strips
//! of JPEG or of uncompressed RGB, in any directory reached through the
//! chain, SubIFDs and the Exif pointer). Every file is also searched for
//! the JPEG streams it embeds anywhere else, which is where the makers keep
//! theirs (inside makernotes, boxes and sections): a stream counts when its
//! headers are well formed up to its first scan (see `jpeg.rs`). The sensor
//! data is never taken for a preview: lossless JPEG (what DNG, CR2 and others
//! compress it with) is not a stream the decoder reads, and the strips of a
//! directory that holds colour filter array data are skipped.
//!
//! Written from the public specifications: TIFF 6.0 and the DNG
//! specification (Adobe), Exif 2.32 (CIPA DC-008), ITU-T T.81 (JPEG) and
//! ISO/IEC 14496-12. What the makers' own containers hold (the signatures,
//! the compression numbers, where the Exif of a CR3 is) was read off CC0
//! sample files from raw.pixls.us, with tools of our own, not from another
//! implementation.
//!
//! This product includes DNG technology under license by Adobe.

use std::cell::Cell;
use std::collections::BTreeSet;

pub use super::tiff::header as tiff_header;
pub use super::{Cost, Dir, Header, Ifd, Meter, Val};
use super::{bmff, jpeg, tiff};
use crate::source::{ByteSource, Sub};

/// The family of a RAW file, as far as its bytes say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// Adobe DNG, and files that are DNG under another extension.
    Dng,
    /// Canon CR2.
    Cr2,
    /// Canon CR3.
    Cr3,
    /// Canon CRW (CIFF).
    Crw,
    /// Olympus ORF (and ORI).
    Orf,
    /// Panasonic RW2, RAW and Leica RWL.
    Rw2,
    /// Fujifilm RAF.
    Raf,
    /// Sigma X3F.
    X3f,
    /// Minolta MRW.
    Mrw,
    /// Phase One IIQ.
    Iiq,
    /// Any other TIFF/EP RAW file: Nikon NEF and NRW, Sony ARW, SR2 and
    /// SRF, Pentax PEF, Samsung SRW, Hasselblad 3FR, Kodak, Epson, Mamiya.
    TiffEp,
}

impl Kind {
    /// Lower-case name.
    pub fn name(self) -> &'static str {
        match self {
            Kind::Dng => "dng",
            Kind::Cr2 => "cr2",
            Kind::Cr3 => "cr3",
            Kind::Crw => "crw",
            Kind::Orf => "orf",
            Kind::Rw2 => "rw2",
            Kind::Raf => "raf",
            Kind::X3f => "x3f",
            Kind::Mrw => "mrw",
            Kind::Iiq => "iiq",
            Kind::TiffEp => "tiff-ep",
        }
    }

    /// Whether the file is a TIFF structure (its directories are read) and
    /// not a container of its own.
    pub fn is_tiff(self) -> bool {
        !matches!(
            self,
            Kind::Crw | Kind::Cr3 | Kind::Raf | Kind::X3f | Kind::Mrw
        )
    }
}

/// Compressions the makers number for their sensor data (Sony, Epson,
/// Samsung, Nikon, Adobe's lossy DNG, Kodak, Pentax, Leaf).
const VENDOR_COMPRESSIONS: [u32; 8] = [99, 32767, 32769, 32772, 34713, 34892, 65000, 65535];
/// PhotometricInterpretation of colour filter array and linear raw data.
const CFA: u32 = 32803;
const LINEAR_RAW: u32 = 34892;

/// Holds sensor data, not a picture.
pub fn is_sensor(ifd: &tiff::Ifd) -> bool {
    ifd.cfa
        || matches!(ifd.photometric, Some(CFA | LINEAR_RAW))
        || ifd
            .compression
            .is_some_and(|c| VENDOR_COMPRESSIONS.contains(&c))
}

/// Makers of cameras and scanners, as their Make tag begins.
const MAKES: [&[u8]; 20] = [
    b"CANON",
    b"NIKON",
    b"SONY",
    b"OLYMPUS",
    b"PANASONIC",
    b"LEICA",
    b"FUJIFILM",
    b"PENTAX",
    b"RICOH",
    b"SAMSUNG",
    b"KODAK",
    b"EASTMAN KODAK",
    b"EPSON",
    b"MINOLTA",
    b"MAMIYA",
    b"LEAF",
    b"PHASE ONE",
    b"HASSELBLAD",
    b"CASIO",
    b"SIGMA",
];

/// How sure [`classify`] is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Evidence {
    /// A signature, or sensor data in the file.
    Strong,
    /// A camera maker's name next to the structure of its files (a SubIFD or
    /// a thumbnail) and nothing else: a TIFF a program saved from a camera's
    /// could look so. [`pictures`] gives none for such a file when it holds no
    /// preview, and it is then a plain TIFF.
    Weak,
}

/// What the first bytes of a file say of it.
pub enum Head {
    /// A family its signature names.
    Family(Kind),
    /// A TIFF header: the directories say the rest.
    Tiff(tiff::Header),
    /// Not a RAW file.
    Other,
}

/// The family `head` starts as, as far as its first 16 bytes say.
pub fn sniff(head: &[u8]) -> Head {
    if head.starts_with(b"FUJIFILMCCD-RAW") {
        return Head::Family(Kind::Raf);
    }
    if head.starts_with(b"FOVb") {
        return Head::Family(Kind::X3f);
    }
    if head.starts_with(b"\0MRM") {
        return Head::Family(Kind::Mrw);
    }
    if bmff::is_cr3(head) {
        return Head::Family(Kind::Cr3);
    }
    // CIFF: a byte order, the offset of the heap (26), "HEAPCCDR".
    if matches!(head.get(..2), Some(b"II")) && head.get(2..6) == Some(&[0x1A, 0, 0, 0][..]) {
        return if head.get(6..14) == Some(b"HEAPCCDR") {
            Head::Family(Kind::Crw)
        } else {
            Head::Other
        };
    }
    let Some(header) = tiff::header(&head, 0) else {
        return Head::Other;
    };
    match header.magic {
        0x4F52 | 0x5352 => return Head::Family(Kind::Orf),
        0x0055 => return Head::Family(Kind::Rw2),
        42 => {}
        _ => return Head::Other,
    }
    if head.get(8..11) == Some(b"CR\x02") {
        return Head::Family(Kind::Cr2);
    }
    if head.get(8..12) == Some(b"IIII") {
        return Head::Family(Kind::Iiq);
    }
    Head::Tiff(header)
}

/// Whether a file that starts with `head` (16 bytes are enough) may be one
/// of a RAW family: it starts with a family's signature, or with a TIFF
/// header of a magic number a family uses (42, which a plain TIFF has too).
pub fn may_be(head: &[u8]) -> bool {
    !matches!(sniff(head), Head::Other)
}

/// The directories of a TIFF-structured file.
pub struct Scan {
    pub header: tiff::Header,
    /// The first directory first.
    pub ifds: Vec<tiff::Ifd>,
    /// The meter said stop before the last directory.
    pub stopped: bool,
}

/// The directories of the TIFF structure at the start of `src`, each told to
/// `meter` as a [`Cost::Directory`]. `cap` is the most bytes of tables held.
pub fn scan(src: &dyn ByteSource, cap: usize, meter: Meter<'_>) -> Option<Scan> {
    let (header, mut walk) = tiff::Walk::new(src, 0, cap)?;
    let mut ifds = Vec::new();
    let mut stopped = false;
    let mut told = 0;
    while let Some(ifd) = walk.next() {
        let cost = walk.examined - told;
        told = walk.examined;
        if !meter(Cost::Directory) || !meter(Cost::Examined(cost)) {
            stopped = true;
            break;
        }
        ifds.push(ifd);
    }
    Some(Scan {
        header,
        ifds,
        stopped,
    })
}

/// The family of the file whose first bytes are `head` and whose directories
/// are `ifds` (only read for a TIFF header), or `None` for anything else, a
/// plain TIFF included. A TIFF-structured file is a RAW file when it holds
/// sensor data (a colour filter array, a maker's compression) or the DNG
/// tags, or carries a camera maker's name and the SubIFD or JPEG thumbnail
/// such a maker writes ([`Evidence::Weak`]).
pub fn classify(head: &[u8], ifds: &[tiff::Ifd]) -> Option<(Kind, Evidence)> {
    if let Head::Family(kind) = sniff(head) {
        return Some((kind, Evidence::Strong));
    }
    if !matches!(sniff(head), Head::Tiff(_)) {
        return None;
    }
    let strong = |k| Some((k, Evidence::Strong));
    if ifds.iter().any(|i| i.dng) {
        return strong(Kind::Dng);
    }
    if ifds.iter().any(|i| is_sensor(i) || i.private_data) {
        return strong(Kind::TiffEp);
    }
    let made_by_camera_maker = ifds.first().is_some_and(|i| {
        let make = i.make.to_ascii_uppercase();
        MAKES.iter().any(|m| make.starts_with(m))
    });
    let camera_structure = ifds.iter().any(|i| i.sub_ifds || i.jpeg.is_some());
    (made_by_camera_maker && camera_structure).then_some((Kind::TiffEp, Evidence::Weak))
}

/// Where a preview is.
#[derive(Clone, Debug)]
pub enum Source {
    /// A JPEG stream at an offset, of this length.
    Jpeg { at: usize, len: usize },
    /// Uncompressed samples laid out in strips.
    Samples(Strips),
}

/// Uncompressed 8 or 16-bit grey or RGB samples, chunky, in untiled strips.
#[derive(Clone, Debug)]
pub struct Strips {
    /// The directory they are of: its place in [`Scan::ifds`].
    pub ifd: usize,
    /// The strips as `(from, to)`, laid end to end.
    pub ranges: Vec<(usize, usize)>,
    /// 1 or 3.
    pub channels: u8,
    /// 16 bits a sample, not 8.
    pub wide: bool,
    /// Samples are little-endian.
    pub le: bool,
}

/// A picture a RAW file carries.
#[derive(Clone, Debug)]
pub struct Candidate {
    pub source: Source,
    pub width: u32,
    pub height: u32,
    /// The Exif orientation (1 to 8) the picture's own Exif gives; the file's
    /// ([`Scan`]'s first directory, [`cr3_orientation`]) when it has none.
    pub orientation: Option<u8>,
}

/// The pictures of a RAW file of family `kind`, to `sink`, which says whether
/// to go on. `scan` holds the directories of a TIFF-structured family; the
/// directories' own pictures come first (JPEG streams, uncompressed
/// previews), then the JPEG streams found anywhere else in the file, outside
/// the strips of sensor data. A picture is given once. What the search costs
/// is told to `meter`. Returns whether it went to the end.
pub fn pictures(
    src: &dyn ByteSource,
    kind: Kind,
    scan: Option<&Scan>,
    meter: Meter<'_>,
    sink: &mut dyn FnMut(Candidate) -> bool,
) -> bool {
    let tiff = scan.filter(|_| kind.is_tiff());
    let mut starts: BTreeSet<usize> = BTreeSet::new();
    // Where sensor data is, which a stream found by its start marker inside
    // must not be taken for.
    let mut sensor: Vec<(usize, usize)> = Vec::new();
    let stopped = Cell::new(false);
    let mut told = |c: Cost| {
        let go = meter(c);
        stopped.set(stopped.get() || !go);
        go
    };
    if let Some(scan) = tiff {
        for (n, ifd) in scan.ifds.iter().enumerate() {
            if is_sensor(ifd) {
                sensor.extend(
                    ifd.chunks
                        .iter()
                        .filter(|c| c.1 > 0)
                        .map(|&(at, len)| (at as usize, len as usize)),
                );
                continue;
            }
            let found =
                jpeg_of(src, ifd, &mut told).or_else(|| ifd_samples(src, n, ifd, scan.header.le));
            if stopped.get() {
                return false;
            }
            if let Some(c) = found {
                if let Source::Jpeg { at, .. } = c.source {
                    starts.insert(at);
                }
                if !sink(c) {
                    return false;
                }
            }
        }
    }
    // By start, with the furthest end of those that start at or before.
    sensor.sort_unstable();
    let mut furthest = 0;
    let reach: Vec<usize> = sensor
        .iter()
        .map(|&(s, len)| {
            furthest = furthest.max(s.saturating_add(len));
            furthest
        })
        .collect();
    let in_sensor = |at: usize| {
        let i = sensor.partition_point(|&(s, _)| s <= at);
        i > 0 && reach[i - 1] > at
    };
    let mut finder = jpeg::Finder::new(src, 0, src.len());
    while let Some((at, info)) = finder.next(&mut told) {
        if starts.contains(&at) || in_sensor(at) {
            continue;
        }
        let c = Candidate {
            source: Source::Jpeg { at, len: info.len },
            width: info.width,
            height: info.height,
            orientation: info.orientation,
        };
        if !sink(c) {
            return false;
        }
    }
    !finder.stopped
}

/// A directory's JPEG picture: JPEGInterchangeFormat, or one strip of JPEG, that
/// is a stream the decoder reads.
pub fn jpeg_of(src: &dyn ByteSource, ifd: &tiff::Ifd, meter: Meter<'_>) -> Option<Candidate> {
    let (at, len) = match (ifd.jpeg, ifd.compression, ifd.chunks.as_slice()) {
        (Some(j), _, _) => j,
        (None, Some(6 | 7), &[one]) if !ifd.tiled => one,
        _ => return None,
    };
    let at = at as usize;
    let end = if len == 0 {
        src.len()
    } else {
        at.saturating_add(len as usize).min(src.len())
    };
    let sub = Sub::new(src, at, end.checked_sub(at)?);
    let info = jpeg::parse(&sub, 0, meter)?;
    Some(Candidate {
        source: Source::Jpeg { at, len: info.len },
        width: info.width,
        height: info.height,
        orientation: info.orientation,
    })
}

/// A directory's uncompressed 8-bit or 16-bit grey or RGB preview.
fn ifd_samples(src: &dyn ByteSource, n: usize, ifd: &tiff::Ifd, le: bool) -> Option<Candidate> {
    let (width, height) = (ifd.width?, ifd.height?);
    let samples = ifd.samples.unwrap_or(1);
    let fits = match (ifd.photometric?, samples) {
        (2, 3) | (1, 1) => {
            ifd.bits.len() == samples as usize
                && ifd.bits.iter().all(|&b| b == 8 || b == 16)
                && ifd.bits.iter().all(|&b| b == ifd.bits[0])
        }
        _ => false,
    };
    if !fits
        || ifd.compression.unwrap_or(1) != 1
        || ifd.planar.unwrap_or(1) != 1
        || ifd.tiled
        || ifd.chunks_lost
        || ifd.chunks.is_empty()
        || width == 0
        || height == 0
    {
        return None;
    }
    let need = sample_bytes(ifd, width, height)?;
    // The strips are read when the preview is decoded; here they must be there.
    let ranges = strips(src, ifd, need)?;
    Some(Candidate {
        source: Source::Samples(Strips {
            ifd: n,
            ranges,
            channels: u8::try_from(samples).ok()?,
            wide: ifd.bits.first() == Some(&16),
            le,
        }),
        width,
        height,
        orientation: None,
    })
}

/// Bytes of a `width` by `height` image of a directory's samples.
fn sample_bytes(ifd: &tiff::Ifd, width: u32, height: u32) -> Option<u64> {
    let per_sample = u64::from(ifd.bits.first()? / 8);
    Some(
        (u64::from(width) * u64::from(height))
            .saturating_mul(u64::from(ifd.samples.unwrap_or(1)))
            .saturating_mul(per_sample),
    )
}

/// The `need` bytes of a directory's strips, laid end to end, as ranges.
fn strips(src: &dyn ByteSource, ifd: &tiff::Ifd, need: u64) -> Option<Vec<(usize, usize)>> {
    let mut left = usize::try_from(need).ok()?;
    let mut ranges = Vec::new();
    for &(at, len) in &ifd.chunks {
        if left == 0 {
            break;
        }
        let at = at as usize;
        // A strip with no stated length is the rest of what is needed.
        let take = if len == 0 {
            left
        } else {
            (len as usize).min(left)
        };
        let end = at.checked_add(take)?;
        if end > src.len() {
            return None;
        }
        ranges.push((at, end));
        left -= take;
    }
    (left == 0).then_some(ranges)
}

/// The orientation of a CR3 file, which its JPEGs do not carry: the TIFF
/// structure in the `CMT1` box of a `uuid` box of `moov`. At most
/// `max_boxes` boxes are read.
pub fn cr3_orientation(src: &dyn ByteSource, max_boxes: usize) -> Option<u8> {
    bmff::orientation(src, max_boxes)
}
