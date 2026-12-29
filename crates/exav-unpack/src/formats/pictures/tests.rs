use super::*;
use crate::source::BlockCache;
use crate::{Format, Limits, Member, detect, walk};
use std::io::Cursor;

/// A meter that lets everything through.
fn free(_: Cost) -> bool {
    true
}

/// A JPEG stream's headers: SOI, a frame of `sof` marker, a scan, `scan`
/// entropy bytes, EOI.
fn stream(sof: u8, precision: u8, w: u16, h: u16, components: u8, scan: &[u8]) -> Vec<u8> {
    let mut d = vec![0xFF, 0xD8, 0xFF, sof];
    d.extend_from_slice(&(8 + 3 * u16::from(components)).to_be_bytes());
    d.push(precision);
    d.extend_from_slice(&h.to_be_bytes());
    d.extend_from_slice(&w.to_be_bytes());
    d.push(components);
    for c in 0..components {
        d.extend_from_slice(&[c + 1, 0x11, 0]);
    }
    d.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 1, 1, 0, 0, 0, 0]);
    d.extend_from_slice(scan);
    d.extend_from_slice(&[0xFF, 0xD9]);
    d
}

fn baseline(w: u16, h: u16) -> Vec<u8> {
    stream(0xC0, 8, w, h, 3, &[1, 2, 3])
}

fn parse(d: &[u8]) -> Option<jpeg::Info> {
    jpeg::parse(&d, 0, &mut free)
}

fn find(d: &[u8]) -> Vec<(usize, jpeg::Info)> {
    let mut finder = jpeg::Finder::new(&d, 0, d.len());
    let mut out = Vec::new();
    while let Some(f) = finder.next(&mut free) {
        out.push(f);
    }
    out
}

/// `d` as a source read a few bytes at a time, so that what is read crosses
/// the seams of the blocks it is read in.
fn cached(d: &[u8]) -> BlockCache<Cursor<Vec<u8>>> {
    BlockCache::with_sizes(Cursor::new(d.to_vec()), 7, 7 * 64).unwrap()
}

#[test]
fn a_jpeg_stream_gives_its_frame_and_its_end() {
    let mut d = baseline(640, 480);
    let len = d.len();
    d.extend_from_slice(&[9, 9, 9]);
    let want = jpeg::Info {
        width: 640,
        height: 480,
        components: 3,
        len,
        orientation: None,
    };
    assert_eq!(parse(&d), Some(want));
    // As the same bytes through a cache of small blocks.
    assert_eq!(jpeg::parse(&cached(&d), 0, &mut free), Some(want));
}

#[test]
fn an_arithmetic_coded_jpeg_is_a_stream() {
    for sof in [0xC9, 0xCA] {
        assert!(parse(&stream(sof, 8, 8, 8, 3, &[])).is_some(), "{sof:#x}");
    }
}

#[test]
fn what_the_decoder_does_not_read_is_not_a_stream() {
    // Lossless and hierarchical frames.
    for sof in [0xC3, 0xC5, 0xC6, 0xC7, 0xCB, 0xCD, 0xCF] {
        assert_eq!(parse(&stream(sof, 8, 8, 8, 3, &[])), None, "SOF {sof:#x}");
    }
    // 12-bit samples, an empty frame, two components, a frame that lies about
    // its components.
    assert_eq!(parse(&stream(0xC0, 12, 8, 8, 3, &[])), None);
    assert_eq!(parse(&stream(0xC0, 8, 0, 8, 3, &[])), None);
    assert_eq!(parse(&stream(0xC0, 8, 8, 0, 3, &[])), None);
    assert_eq!(parse(&stream(0xC0, 8, 8, 8, 2, &[])), None);
    let mut d = baseline(8, 8);
    // SOI, marker, length, precision, height, width, then the count.
    d[11] = 4;
    assert_eq!(parse(&d), None);
    // A scan before any frame, and a second start marker or an end marker
    // before the scan.
    let scan_first = [
        0xFF, 0xD8, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0, 0, 1, 2, 0xFF, 0xD9,
    ];
    assert_eq!(parse(&scan_first), None);
    assert_eq!(parse(&[0xFF, 0xD8, 0xFF, 0xD8, 0xFF, 0xD9]), None);
    assert_eq!(parse(&[0xFF, 0xD8, 0xFF, 0xD9]), None);
    // Not even a start marker, or one with nothing after it.
    assert_eq!(parse(&[0xFF, 0xD8]), None);
    assert_eq!(parse(b""), None);
}

#[test]
fn a_segment_longer_than_the_data_is_not_a_stream() {
    let d = baseline(8, 8);
    // Up to the end of the scan header (past it the stream is cut short, not
    // refused).
    let header = d.windows(2).position(|w| w == [0xFF, 0xDA]).unwrap() + 2 + 8;
    for cut in 0..header {
        assert_eq!(parse(&d[..cut]), None, "cut at {cut}");
    }
    assert_eq!(parse(&d[..header]).unwrap().len, header);
    // A comment segment that claims more than there is.
    let mut d = vec![0xFF, 0xD8, 0xFF, 0xFE, 0xFF, 0xFF, 1, 2, 3];
    assert_eq!(parse(&d), None);
    // A segment length under two.
    d = vec![0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x01, 0xFF, 0xDA];
    assert_eq!(parse(&d), None);
}

#[test]
fn fill_bytes_before_a_marker_are_skipped() {
    let mut d = baseline(8, 8);
    d.splice(2..2, [0xFF, 0xFF, 0xFF]);
    assert_eq!(parse(&d).unwrap().width, 8);
}

#[test]
fn the_end_marker_is_not_taken_from_stuffed_bytes_or_restarts() {
    // 0xFF 0x00 is a data byte, 0xFF 0xD0 to 0xD7 a restart: neither ends it.
    let d = stream(
        0xC0,
        8,
        8,
        8,
        3,
        &[0xFF, 0x00, 0xFF, 0xD3, 0x12, 0xFF, 0x00],
    );
    assert_eq!(parse(&d).unwrap().len, d.len());
    assert_eq!(jpeg::parse(&cached(&d), 0, &mut free).unwrap().len, d.len());
    // A stream with no end marker runs to the end of the data.
    let mut cut = d.clone();
    cut.truncate(cut.len() - 2);
    assert_eq!(parse(&cut).unwrap().len, cut.len());
    // A progressive stream's markers between scans are skipped by length: the
    // table marker holds an end-of-image look-alike that is not one.
    let mut p = stream(0xC2, 8, 8, 8, 3, &[1]);
    let at = p.len() - 2;
    p.splice(
        at..at,
        [
            0xFF, 0xC4, 0x00, 0x06, 0xFF, 0xD9, 1, 2, 0xFF, 0xDA, 0, 8, 1, 1, 0, 0, 0, 0, 7,
        ],
    );
    assert_eq!(parse(&p).unwrap().len, p.len());
    assert_eq!(jpeg::parse(&cached(&p), 0, &mut free).unwrap().len, p.len());
}

#[test]
fn the_start_markers_in_a_file_are_found_in_order_and_not_inside_each_other() {
    let a = baseline(10, 20);
    let b = baseline(30, 40);
    let lossless = stream(0xC3, 8, 99, 99, 1, &[5, 5]);
    let mut d = vec![0u8; 5];
    d.extend_from_slice(&a);
    d.extend_from_slice(&[0xFF, 0xD8, 0xFF, 7, 7]);
    d.extend_from_slice(&lossless);
    d.extend_from_slice(&b);
    let got: Vec<(usize, u32, u32)> = find(&d)
        .iter()
        .map(|(at, i)| (*at, i.width, i.height))
        .collect();
    let b_at = 5 + a.len() + 5 + lossless.len();
    assert_eq!(got, vec![(5, 10, 20), (b_at, 30, 40)]);
    // A stream inside a comment segment (a thumbnail in an APP1 segment is
    // found by itself, but the outer stream is walked past it, once).
    let inner = baseline(4, 4);
    let mut outer = vec![0xFF, 0xD8, 0xFF, 0xE1];
    outer.extend_from_slice(&((inner.len() + 2) as u16).to_be_bytes());
    outer.extend_from_slice(&inner);
    outer.extend_from_slice(&baseline(50, 50)[2..]);
    let found = find(&outer);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].0, found[0].1.width), (0, 50));
}

/// The headers of a stream are not capped at a count of segments: a picture
/// behind a long run of them is found.
#[test]
fn a_header_of_many_segments_is_read() {
    let mut d = vec![0xFF, 0xD8];
    for _ in 0..3000 {
        d.extend_from_slice(&[0xFF, 0xFE, 0, 2]);
    }
    d.extend_from_slice(&baseline(8, 8)[2..]);
    assert_eq!(parse(&d).map(|i| i.width), Some(8));
}

/// What a search costs is told to the meter, and a meter that says stop ends
/// it: the walk through a file of comment segments that run through every
/// start marker after them.
#[test]
fn a_meter_that_says_stop_ends_the_search() {
    let mut d = Vec::new();
    for _ in 0..4000 {
        d.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x06, 0, 0]);
    }
    let mut spent = 0u64;
    let mut finder = jpeg::Finder::new(&d, 0, d.len());
    let found = finder.next(&mut |c| {
        if let Cost::Examined(n) = c {
            spent += n;
        }
        spent < 1000
    });
    assert!(found.is_none());
    assert!(finder.stopped);
    assert!((1000..2000).contains(&spent), "{spent}");
    // With room to spare it reads to the end and finds nothing.
    let mut finder = jpeg::Finder::new(&d, 0, d.len());
    assert!(finder.next(&mut free).is_none());
    assert!(!finder.stopped);
}

#[test]
fn the_orientation_of_a_streams_exif_is_read() {
    // APP1: "Exif", a little-endian TIFF with one SHORT entry, tag 0x112.
    let mut exif = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0".to_vec();
    exif.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]);
    let mut d = vec![0xFF, 0xD8, 0xFF, 0xE1];
    d.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
    d.extend_from_slice(&exif);
    d.extend_from_slice(&baseline(8, 8)[2..]);
    assert_eq!(parse(&d).unwrap().orientation, Some(6));
    // A value outside 1 to 8 is none.
    let at = d.windows(2).position(|w| w == [6, 0]).unwrap();
    d[at] = 9;
    assert_eq!(parse(&d).unwrap().orientation, None);
    // A segment that is not Exif says nothing.
    let mut other = d.clone();
    other[6] = b'X';
    d[at] = 6;
    other[at] = 6;
    assert_eq!(parse(&other).unwrap().orientation, None);
}

#[test]
fn the_first_exif_segment_gives_the_orientation() {
    let app1 = |o: u8| {
        let mut exif = b"Exif\0\0II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0".to_vec();
        exif.extend_from_slice(&[o, 0, 0, 0, 0, 0, 0, 0]);
        let mut seg = vec![0xFF, 0xE1];
        seg.extend_from_slice(&((exif.len() + 2) as u16).to_be_bytes());
        seg.extend_from_slice(&exif);
        seg
    };
    // An XMP segment first says nothing; of two Exif segments, the first wins.
    let mut d = vec![
        0xFF, 0xD8, 0xFF, 0xE1, 0x00, 0x08, b'h', b't', b't', b'p', 0, 0,
    ];
    d.extend_from_slice(&app1(6));
    d.extend_from_slice(&app1(3));
    d.extend_from_slice(&baseline(8, 8)[2..]);
    assert_eq!(parse(&d).unwrap().orientation, Some(6));
}

/// A little-endian TIFF of one directory of `entries` (tag, type, count,
/// value), all inline, whose next directory is `next`.
fn one_directory(entries: &[(u16, u16, u32, u32)], next: u32) -> Vec<u8> {
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    d.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for &(tag, typ, count, value) in entries {
        d.extend_from_slice(&tag.to_le_bytes());
        d.extend_from_slice(&typ.to_le_bytes());
        d.extend_from_slice(&count.to_le_bytes());
        d.extend_from_slice(&value.to_le_bytes());
    }
    d.extend_from_slice(&next.to_le_bytes());
    d
}

fn ifds(d: &[u8], cap: usize) -> Vec<tiff::Ifd> {
    tiff::Walk::new(&d, 0, cap).unwrap().1.collect()
}

#[test]
fn a_tiffs_orientation_needs_its_magic_and_a_value_from_1_to_8() {
    let tiff = |magic: u16, value: u16| {
        let mut d = b"II".to_vec();
        d.extend_from_slice(&magic.to_le_bytes());
        d.extend_from_slice(&[8, 0, 0, 0, 1, 0, 0x12, 1, 3, 0, 1, 0, 0, 0]);
        d.extend_from_slice(&value.to_le_bytes());
        d.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        d
    };
    let orientation = |d: &[u8]| tiff::orientation(&d, 0);
    assert_eq!(orientation(&tiff(42, 8)), Some(8));
    assert_eq!(orientation(&tiff(42, 0)), None);
    assert_eq!(orientation(&tiff(42, 9)), None);
    assert_eq!(orientation(&tiff(43, 8)), None);
    assert_eq!(orientation(b"II*\0"), None);
}

#[test]
fn a_directory_that_points_at_itself_is_one_directory() {
    // SubIFDs and the next directory both name the directory itself.
    let d = one_directory(&[(0x14A, 4, 1, 8)], 8);
    assert_eq!(ifds(&d, 1 << 20).len(), 1);
    // The Exif pointer too.
    let d = one_directory(&[(0x8769, 4, 1, 8)], 0);
    assert_eq!(ifds(&d, 1 << 20).len(), 1);
}

/// There is no count of directories to run out of: a chain of any length is
/// read, as far as whoever asks goes.
#[test]
fn a_long_chain_of_directories_is_read_whole() {
    let mut d = b"II*\0\x08\0\0\0".to_vec();
    for k in 0..300u32 {
        let at = 8 + k * 6;
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&(if k == 299 { 0 } else { at + 6 }).to_le_bytes());
    }
    assert_eq!(ifds(&d, 1 << 20).len(), 300);
}

#[test]
fn a_directory_of_a_great_many_entries_is_read() {
    let entry = (0x9999, 3, 1, 0);
    assert_eq!(ifds(&one_directory(&[entry; 5000], 0), 0).len(), 1);
}

#[test]
fn a_sub_ifd_tag_is_followed_to_all_its_pointers() {
    // `n` pointers, out of line after the directory, each to an empty
    // directory of its own.
    let build = |n: u32| {
        let list = 8 + 2 + 12 + 4;
        let mut d = one_directory(&[(0x14A, 4, n, list)], 0);
        for k in 0..n {
            d.extend_from_slice(&(list + 4 * n + 6 * k).to_le_bytes());
        }
        for _ in 0..n {
            d.extend_from_slice(&[0; 6]);
        }
        d
    };
    assert_eq!(ifds(&build(40), 1 << 20).len(), 41);
    // Held tables are bounded by what the caller says: one over it is lost.
    assert_eq!(ifds(&build(40), 4 * 40 - 1).len(), 1);
    assert_eq!(ifds(&build(40), 4 * 40).len(), 41);
}

#[test]
fn a_list_of_strips_over_the_cap_is_lost_and_one_at_it_is_kept() {
    // StripOffsets and StripByteCounts of `n` LONGs each, out of line after the
    // directory.
    let build = |n: u32| {
        let first = 8 + 2 + 2 * 12 + 4;
        let mut d = one_directory(
            &[
                (0x111, 4, n, first as u32),
                (0x117, 4, n, first as u32 + 4 * n),
            ],
            0,
        );
        d.extend(std::iter::repeat_n(7u8, 8 * n as usize));
        d
    };
    let at_cap = &ifds(&build(100), 800)[0];
    assert!(!at_cap.chunks_lost);
    assert_eq!(at_cap.chunks.len(), 100);
    // The second table is the one that does not fit.
    let over = &ifds(&build(100), 799)[0];
    assert!(over.chunks_lost);
    assert!(over.chunks.is_empty());
}

/// The value of an entry of a directory built by [`tiff`].
enum V {
    /// In the entry.
    Inline(u32),
    /// After the directory.
    Out(Vec<u8>),
    /// The offset of the data blob of that number.
    Data(usize),
    /// The offset of the directory of that number.
    Ifd(usize),
    /// LONGs after the directory: the offsets of those data blobs.
    DataList(Vec<usize>),
}

type Entry = (u16, u16, u32, V);

/// A little-endian TIFF of `ifds`, one after the other, each followed by the
/// values that do not fit its entries, then the `data` blobs.
fn tiff(ifds: &[Vec<Entry>], data: &[&[u8]]) -> Vec<u8> {
    let even = |n: usize| n + n % 2;
    let blob = |v: &V| match v {
        V::Out(b) => even(b.len()),
        V::DataList(l) => 4 * l.len(),
        _ => 0,
    };
    let mut starts = Vec::new();
    let mut at = 8;
    for ifd in ifds {
        starts.push(at);
        at += 2 + 12 * ifd.len() + 4 + ifd.iter().map(|e| blob(&e.3)).sum::<usize>();
    }
    let mut data_at = Vec::new();
    for d in data {
        data_at.push(at);
        at += d.len();
    }
    let mut out = b"II*\0\x08\0\0\0".to_vec();
    for (k, ifd) in ifds.iter().enumerate() {
        out.extend_from_slice(&(ifd.len() as u16).to_le_bytes());
        let mut blobs = Vec::new();
        let mut blob_at = starts[k] + 2 + 12 * ifd.len() + 4;
        for (tag, typ, count, v) in ifd {
            let value = match v {
                V::Inline(x) => *x,
                V::Data(i) => data_at[*i] as u32,
                V::Ifd(i) => starts[*i] as u32,
                V::Out(b) => {
                    let here = blob_at;
                    blob_at += even(b.len());
                    blobs.extend_from_slice(b);
                    if b.len() % 2 == 1 {
                        blobs.push(0);
                    }
                    here as u32
                }
                V::DataList(l) => {
                    let here = blob_at;
                    blob_at += 4 * l.len();
                    for i in l {
                        blobs.extend_from_slice(&(data_at[*i] as u32).to_le_bytes());
                    }
                    here as u32
                }
            };
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&typ.to_le_bytes());
            out.extend_from_slice(&count.to_le_bytes());
            out.extend_from_slice(&value.to_le_bytes());
        }
        out.extend_from_slice(&starts.get(k + 1).map_or(0, |&s| s as u32).to_le_bytes());
        out.extend_from_slice(&blobs);
    }
    for d in data {
        out.extend_from_slice(d);
    }
    out
}

/// The entries of an uncompressed grey image of `w` by `h` whose strip is data
/// blob `strip` of `len` bytes.
fn grey(w: u32, h: u32, strip: usize, len: u32) -> Vec<Entry> {
    vec![
        (0x100, 4, 1, V::Inline(w)),
        (0x101, 4, 1, V::Inline(h)),
        (0x102, 3, 1, V::Inline(8)),
        (0x103, 3, 1, V::Inline(1)),
        (0x106, 3, 1, V::Inline(1)),
        (0x111, 4, 1, V::Data(strip)),
        (0x115, 3, 1, V::Inline(1)),
        (0x116, 4, 1, V::Inline(h)),
        (0x117, 4, 1, V::Inline(len)),
    ]
}

/// A TIFF of pages: each an uncompressed grey image with one strip,
/// `(width, height, strip)`.
fn pages(pages: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let ifds: Vec<Vec<Entry>> = pages
        .iter()
        .enumerate()
        .map(|(k, &(w, h, s))| grey(w, h, k, s.len() as u32))
        .collect();
    let data: Vec<&[u8]> = pages.iter().map(|p| p.2).collect();
    tiff(&ifds, &data)
}

/// `(name, bytes, range, unsupported)` of each member of the file.
type Members = Vec<(String, Vec<u8>, Option<(u64, u64)>, Option<&'static str>)>;

fn members_within(fmt: Format, data: &[u8], limits: Limits) -> (Members, Option<String>) {
    let mut budget = Budget::new(limits);
    let mut out = Vec::new();
    let end = walk(fmt, &data, &mut budget, &mut |meta, content, _| {
        let bytes = match content {
            Some(Member::Bytes(b)) => b,
            Some(Member::Stream(r)) => {
                let mut b = Vec::new();
                r.read_to_end(&mut b).unwrap();
                b
            }
            None => Vec::new(),
        };
        out.push((meta.name.clone(), bytes, meta.range, meta.unsupported));
        None::<()>
    });
    (out, end.err().map(|e| e.reason))
}

fn members(fmt: Format, data: &[u8]) -> Members {
    let (m, end) = members_within(fmt, data, Limits::default());
    assert_eq!(end, None);
    m
}

use crate::Budget;

#[test]
fn a_plain_tiff_gives_each_page_after_the_first_as_a_tiff_of_its_own() {
    let d = pages(&[
        (2, 2, &[1, 2, 3, 4]),
        (3, 1, &[5, 6, 7]),
        (1, 3, &[8, 9, 10]),
    ]);
    assert_eq!(detect(&d), Some(Format::Tiff));
    let m = members(Format::Tiff, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["ifd-1.tif", "ifd-2.tif"]
    );
    for ((_, bytes, range, _), (w, h, strip)) in m
        .iter()
        .zip([(3, 1, &[5u8, 6, 7][..]), (1, 3, &[8, 9, 10][..])])
    {
        assert_eq!(*range, None);
        // The member is a TIFF of one directory with its image.
        let own = ifds(bytes, 1 << 20);
        assert_eq!(own.len(), 1);
        assert_eq!((own[0].width, own[0].height), (Some(w), Some(h)));
        assert_eq!(own[0].compression, Some(1));
        assert_eq!(own[0].next, 0);
        let (at, len) = own[0].chunks[0];
        assert_eq!(&bytes[at as usize..(at + len) as usize], strip);
        assert_eq!(bytes.len(), (at + len) as usize);
    }
    // The pages are read where they lie, through a cache of small blocks too.
    let (cut, _) = members_within(Format::Tiff, &d, Limits::default());
    let mut budget = Budget::new(Limits::default());
    let mut names = Vec::new();
    let c = cached(&d);
    walk(Format::Tiff, &c, &mut budget, &mut |meta, content, _| {
        let mut b = Vec::new();
        if let Some(Member::Stream(r)) = content {
            r.read_to_end(&mut b).unwrap();
        }
        names.push((meta.name.clone(), b));
        None::<()>
    })
    .unwrap();
    assert_eq!(
        names,
        cut.into_iter().map(|m| (m.0, m.1)).collect::<Vec<_>>()
    );
}

#[test]
fn a_page_of_several_strips_is_one_file_with_them_all() {
    // Directory 0 is a small image; directory 1 has two strips, listed in the
    // reverse of the order they lie in.
    let page1: Vec<Entry> = vec![
        (0x100, 4, 1, V::Inline(1)),
        (0x101, 4, 1, V::Inline(2)),
        (0x102, 3, 1, V::Inline(8)),
        (0x103, 3, 1, V::Inline(1)),
        (0x106, 3, 1, V::Inline(1)),
        (0x111, 4, 2, V::DataList(vec![2, 1])),
        (0x116, 4, 1, V::Inline(1)),
        (
            0x117,
            4,
            2,
            V::Out([1u32.to_le_bytes(), 1u32.to_le_bytes()].concat()),
        ),
    ];
    let d = tiff(&[grey(1, 1, 0, 1), page1], &[&[1], &[0xAA], &[0xBB]]);
    let m = members(Format::Tiff, &d);
    assert_eq!(m.len(), 1);
    let own = ifds(&m[0].1, 1 << 20);
    assert_eq!(own.len(), 1);
    let strips: Vec<u8> = own[0]
        .chunks
        .iter()
        .flat_map(|&(at, len)| m[0].1[at as usize..(at + len) as usize].to_vec())
        .collect();
    // In the order the directory lists them.
    assert_eq!(strips, [0xBB, 0xAA]);
}

#[test]
fn a_directory_with_no_image_is_no_picture() {
    // A second directory with a width and no strips, and a third with
    // neither.
    let d = tiff(
        &[
            grey(1, 1, 0, 1),
            vec![(0x100, 4, 1, V::Inline(7))],
            vec![(0x112, 3, 1, V::Inline(1))],
        ],
        &[&[1]],
    );
    assert_eq!(ifds(&d, 1 << 20).len(), 3);
    assert!(members(Format::Tiff, &d).is_empty());
}

/// The members are charged to the member limit, the directories read too.
#[test]
fn pages_are_counted_against_the_member_limit() {
    let strip: &[u8] = &[1, 2, 3, 4];
    let d = pages(&[(2, 2, strip); 6]);
    // Five members fit 8, and six directories more do not.
    let (m, end) = members_within(
        Format::Tiff,
        &d,
        Limits {
            max_members: 8,
            ..Limits::default()
        },
    );
    assert!(end.unwrap().contains("file count"));
    assert!(m.len() < 5);
    let (m, end) = members_within(
        Format::Tiff,
        &d,
        Limits {
            max_members: 11,
            ..Limits::default()
        },
    );
    assert_eq!(end, None);
    assert_eq!(m.len(), 5);
}

/// An APP1 Exif segment whose IFD1 names `thumb` as its JPEG, and an APP2
/// multi-picture index naming the `after` picture, to be put after the
/// image; `after_at` is where that picture starts in the file.
fn exif_and_index(thumb: &[u8], after: Option<(usize, usize)>) -> (Vec<u8>, Vec<u8>) {
    // IFD0 with no entries, chained to IFD1 of two entries.
    let mut tiff = b"II*\0\x08\0\0\0".to_vec();
    tiff.extend_from_slice(&0u16.to_le_bytes());
    tiff.extend_from_slice(&14u32.to_le_bytes());
    let thumb_at = 14 + 2 + 2 * 12 + 4;
    tiff.extend_from_slice(&2u16.to_le_bytes());
    for (tag, value) in [(0x201u16, thumb_at as u32), (0x202, thumb.len() as u32)] {
        tiff.extend_from_slice(&tag.to_le_bytes());
        tiff.extend_from_slice(&4u16.to_le_bytes());
        tiff.extend_from_slice(&1u32.to_le_bytes());
        tiff.extend_from_slice(&value.to_le_bytes());
    }
    tiff.extend_from_slice(&0u32.to_le_bytes());
    tiff.extend_from_slice(thumb);
    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend_from_slice(&tiff);
    let seg = |marker: u8, body: &[u8]| {
        let mut s = vec![0xFF, marker];
        s.extend_from_slice(&((body.len() + 2) as u16).to_be_bytes());
        s.extend_from_slice(body);
        s
    };
    let app1 = seg(0xE1, &app1);
    let Some((offset, size)) = after else {
        return (app1, Vec::new());
    };
    // The index: one entry, the table of two pictures, the first the file.
    let mut mpf = b"MPF\0II*\0\x08\0\0\0".to_vec();
    mpf.extend_from_slice(&1u16.to_le_bytes());
    for v in [
        0xB002u16.to_le_bytes().to_vec(),
        7u16.to_le_bytes().to_vec(),
        32u32.to_le_bytes().to_vec(),
        (8u32 + 2 + 12 + 4).to_le_bytes().to_vec(),
    ] {
        mpf.extend_from_slice(&v);
    }
    mpf.extend_from_slice(&0u32.to_le_bytes());
    for (attr, size, offset) in [
        (0x0003_0000u32, 0u32, 0u32),
        (0, size as u32, offset as u32),
    ] {
        mpf.extend_from_slice(&attr.to_le_bytes());
        mpf.extend_from_slice(&size.to_le_bytes());
        mpf.extend_from_slice(&offset.to_le_bytes());
        mpf.extend_from_slice(&[0; 4]);
    }
    (app1, seg(0xE2, &mpf))
}

/// A JPEG of a frame and a scan, with the segments `before` them.
fn jpeg_with(before: &[u8], after: &[u8]) -> Vec<u8> {
    let mut d = vec![0xFF, 0xD8];
    d.extend_from_slice(before);
    d.extend_from_slice(&baseline(8, 8)[2..]);
    d.extend_from_slice(after);
    d
}

/// A JPEG with an Exif thumbnail, a second picture after the image that a
/// multi-picture index names (when `indexed`), and the file's own picture.
fn photo(indexed: bool) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let thumb = baseline(4, 4);
    let second = baseline(5, 5);
    // The segments' sizes do not depend on the offset they hold.
    let (app1, app2) = exif_and_index(&thumb, indexed.then_some((0, second.len())));
    let main = baseline(8, 8);
    let image_end = 2 + app1.len() + app2.len() + main.len() - 2;
    let (app1, app2) = if indexed {
        // Offsets of the pictures count from the index's header, after the
        // identifier: 4 bytes into the segment's body, which is 4 bytes in.
        let header = 2 + app1.len() + 4 + 4;
        exif_and_index(&thumb, Some((image_end - header, second.len())))
    } else {
        (app1, app2)
    };
    let mut d = jpeg_with(&[app1, app2].concat(), &second);
    assert_eq!(d.len(), image_end + second.len());
    d.truncate(image_end + second.len());
    (d, thumb, second)
}

#[test]
fn a_jpeg_gives_its_thumbnail_and_the_pictures_of_its_index_once_each() {
    let (d, thumb, second) = photo(true);
    assert_eq!(detect(&d), Some(Format::Jpeg));
    let m = members(Format::Jpeg, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["thumbnail.jpg", "multi-picture-2.jpg"]
    );
    assert_eq!(m[0].1, thumb);
    assert_eq!(m[1].1, second);
    // Each as a range of the file, which is where the scanner reads it.
    for (_, bytes, range, _) in &m {
        let (at, len) = range.unwrap();
        assert_eq!(&d[at as usize..(at + len) as usize], &bytes[..]);
    }
    // The same through a cache of small blocks.
    let mut budget = Budget::new(Limits::default());
    let mut names = Vec::new();
    walk(Format::Jpeg, &cached(&d), &mut budget, &mut |meta, _, _| {
        names.push(meta.name.clone());
        None::<()>
    })
    .unwrap();
    assert_eq!(names, ["thumbnail.jpg", "multi-picture-2.jpg"]);
}

#[test]
fn a_picture_after_the_image_is_found_without_an_index() {
    let (d, thumb, second) = photo(false);
    let m = members(Format::Jpeg, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["thumbnail.jpg", "embedded-2.jpg"]
    );
    assert_eq!(m[0].1, thumb);
    assert_eq!(m[1].1, second);
}

/// A picture is the last thing a file is taken for: a file that starts with a
/// JPEG's bytes and holds a PDF's header is read as the PDF it also is.
#[test]
fn a_file_that_is_another_format_too_is_not_taken_for_a_picture() {
    let mut d = vec![0xFF, 0xD8, 0xFF, 0xFE, 0, 20];
    d.extend_from_slice(b"%PDF-1.4\n");
    d.resize(64, b' ');
    assert_eq!(detect(&d), Some(Format::Pdf));
    // Without the header it is the JPEG it starts as.
    d[6] = b'x';
    assert_eq!(detect(&d), Some(Format::Jpeg));
}

#[test]
fn a_jpeg_with_no_other_picture_has_no_member() {
    assert!(members(Format::Jpeg, &baseline(8, 8)).is_empty());
    assert!(members(Format::Jpeg, &[0xFF, 0xD8, 0xFF]).is_empty());
}

#[test]
fn a_thumbnail_that_is_no_stream_is_no_member() {
    let (mut d, _, _) = photo(false);
    // Break the thumbnail's frame: it was a stream, and is not.
    let at = d.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
    d[at + 1] = 0xC3;
    let m = members(Format::Jpeg, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["embedded-1.jpg"]
    );
}

/// The searches are charged to the scan budget, so that a file made to cost
/// them is a limit and not a hang.
#[test]
fn the_search_for_streams_is_charged_to_the_scan_budget() {
    let mut d = vec![0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x06, 0, 0];
    for _ in 0..2000 {
        d.extend_from_slice(&[0xFF, 0xD8, 0xFF, 0xFE, 0x00, 0x06, 0, 0]);
    }
    let (m, end) = members_within(Format::Jpeg, &d, Limits::default());
    assert!(m.is_empty());
    assert_eq!(end, None);
    let (m, end) = members_within(
        Format::Jpeg,
        &d,
        Limits {
            max_scanned_bytes: 1000,
            ..Limits::default()
        },
    );
    assert!(m.is_empty());
    assert!(end.unwrap().contains("scanned bytes"));
}

/// The entries of a multi-picture index can all name one picture: its data is
/// charged each time it is gone through for its end.
#[test]
fn an_index_that_repeats_a_picture_is_charged_for_it() {
    let first = stream(0xC0, 8, 8, 8, 1, &[]);
    let read = |entries: usize| {
        let mut index = b"MPF\0II*\0".to_vec();
        index.extend_from_slice(&8u32.to_le_bytes());
        index.extend_from_slice(&1u16.to_le_bytes());
        index.extend_from_slice(&0xB002u16.to_le_bytes());
        index.extend_from_slice(&7u16.to_le_bytes());
        index.extend_from_slice(&(16 * entries as u32).to_le_bytes());
        // Counted from the header after `MPF`: the table, then the picture.
        let table_at = 26;
        index.extend_from_slice(&(table_at as u32).to_le_bytes());
        index.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..entries {
            let mut entry = [0u32; 4];
            entry[2] = (table_at + 16 * entries + first.len() - 2) as u32;
            index.extend(entry.iter().flat_map(|v| v.to_le_bytes()));
        }
        let mut d = vec![0xFF, 0xD8, 0xFF, 0xE2];
        d.extend_from_slice(&(2 + index.len() as u16).to_be_bytes());
        d.extend_from_slice(&index);
        d.extend_from_slice(&first[2..]);
        d.extend_from_slice(&stream(0xC0, 8, 8, 8, 1, &[1; 5000]));
        let limits = Limits {
            max_scanned_bytes: 100_000,
            ..Limits::default()
        };
        members_within(Format::Jpeg, &d, limits)
    };
    let (m, end) = read(3);
    assert_eq!((m.len(), end), (1, None));
    assert!(read(100).1.unwrap().contains("scanned bytes"));
}

/// The entries of an Exif directory can all be the same table, in every
/// segment of a file: what is read of it is charged.
#[test]
fn the_tables_of_an_exif_segment_are_charged() {
    let read = |entries: usize| {
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend(one_directory(&vec![(0x14A, 4, 1000, 8); entries], 0));
        exif.resize(20_000, 0);
        let mut d = vec![0xFF, 0xD8, 0xFF, 0xE1];
        d.extend_from_slice(&(2 + exif.len() as u16).to_be_bytes());
        d.extend_from_slice(&exif);
        d.extend_from_slice(&baseline(8, 8)[2..]);
        let limits = Limits {
            max_scanned_bytes: 200_000,
            ..Limits::default()
        };
        members_within(Format::Jpeg, &d, limits)
    };
    assert_eq!(read(10).1, None);
    assert!(read(1000).1.unwrap().contains("scanned bytes"));
}

/// The bytes of an entry of a type its tag cannot have are not read.
#[test]
fn a_table_of_the_wrong_type_is_not_read() {
    struct Asked(Vec<u8>, std::cell::Cell<usize>);
    impl ByteSource for Asked {
        fn len(&self) -> usize {
            self.0.len()
        }
        fn window(&self, off: usize, len: usize) -> std::borrow::Cow<'_, [u8]> {
            let w = self.0.window(off, len);
            self.1.set(self.1.get().max(w.len()));
            w
        }
        fn identity(&self) -> (usize, usize) {
            self.0.identity()
        }
    }
    // Strip offsets as longs, then as doubles.
    for (typ, count, most) in [(4, 2000, 8000), (12, 1000, 100)] {
        let mut d = one_directory(&[(0x111, typ, count, 100)], 0);
        d.resize(10_000, 0);
        let src = Asked(d, Default::default());
        let (_, walk) = tiff::Walk::new(&src, 0, usize::MAX).unwrap();
        assert!(walk.last().unwrap().chunks_lost);
        assert!(src.1.get() <= most, "{typ}: {}", src.1.get());
        assert!(typ != 4 || src.1.get() == most);
    }
}

/// The boxes of an ISO base media file: `size`, `kind`, `body`.
fn bmff_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut d = ((8 + body.len()) as u32).to_be_bytes().to_vec();
    d.extend_from_slice(kind);
    d.extend_from_slice(body);
    d
}

fn orientation_tiff(o: u16) -> Vec<u8> {
    one_directory(&[(0x112, 3, 1, u32::from(o))], 0)
}

/// A `uuid` box: 16 bytes naming its type, then `children`.
fn bmff_uuid(children: &[u8]) -> Vec<u8> {
    let mut body = vec![0xAB; 16];
    body.extend_from_slice(children);
    bmff_box(b"uuid", &body)
}

/// A box laid out as a CR3 lays out its Exif: moov > uuid > CMT1.
fn cr3_moov(orientation: u16) -> Vec<u8> {
    let cmt1 = bmff_box(b"CMT1", &orientation_tiff(orientation));
    bmff_box(b"moov", &bmff_uuid(&cmt1))
}

const BOXES: usize = 256;

fn cr3_orientation(d: &[u8]) -> Option<u8> {
    bmff::orientation(&d, BOXES)
}

#[test]
fn an_orientation_is_the_cmt1_box_of_a_uuid_box_of_moov() {
    assert_eq!(cr3_orientation(&cr3_moov(6)), Some(6));
    // After the boxes that come first in a file, and before the ones that
    // follow it.
    let mut d = bmff_box(b"ftyp", b"crx \0\0\0\x01");
    d.extend_from_slice(&bmff_box(b"free", &[0; 9]));
    d.extend_from_slice(&bmff_uuid(&bmff_box(b"CMT1", &orientation_tiff(3))));
    d.extend_from_slice(&cr3_moov(8));
    d.extend_from_slice(&bmff_box(b"mdat", &[0; 20]));
    assert_eq!(cr3_orientation(&d), Some(8));
    // The other boxes of `moov` and of the `uuid` box are passed over.
    let cmt1 = bmff_box(b"CMT1", &orientation_tiff(5));
    let mut inner = bmff_box(b"CNCV", b"Canon");
    inner.extend_from_slice(&bmff_box(b"CMT0", &orientation_tiff(2)));
    inner.extend_from_slice(&cmt1);
    let mut moov = bmff_box(b"trak", &bmff_box(b"CMT1", &orientation_tiff(2)));
    moov.extend_from_slice(&bmff_uuid(&inner));
    assert_eq!(cr3_orientation(&bmff_box(b"moov", &moov)), Some(5));
}

#[test]
fn an_orientation_is_nowhere_else() {
    let tiff = orientation_tiff(6);
    let cmt1 = bmff_box(b"CMT1", &tiff);
    // At the top, a TIFF box that is not in a `uuid` box of `moov`.
    assert_eq!(cr3_orientation(&cmt1), None);
    assert_eq!(cr3_orientation(&bmff_uuid(&cmt1)), None);
    assert_eq!(cr3_orientation(&bmff_box(b"moov", &cmt1)), None);
    // In a box of `moov` that is not a `uuid` box.
    let other = bmff_box(b"trak", &cmt1);
    assert_eq!(cr3_orientation(&bmff_box(b"moov", &other)), None);
    let other = bmff_box(b"trak", &bmff_uuid(&cmt1));
    assert_eq!(cr3_orientation(&bmff_box(b"moov", &other)), None);
    // A `moov` box inside another box is not looked for.
    assert_eq!(cr3_orientation(&bmff_box(b"free", &cr3_moov(6))), None);
    // Another `uuid` box in between is one level too many.
    let deeper = bmff_box(b"moov", &bmff_uuid(&bmff_uuid(&cmt1)));
    assert_eq!(cr3_orientation(&deeper), None);
    // A CMT1 box that holds no orientation, one out of range, or no TIFF.
    let moov = |b: &[u8]| bmff_box(b"moov", &bmff_uuid(b));
    let plain = bmff_box(b"CMT1", &one_directory(&[(0x10F, 3, 1, 1)], 0));
    assert_eq!(cr3_orientation(&moov(&plain)), None);
    assert_eq!(cr3_orientation(&cr3_moov(9)), None);
    assert_eq!(cr3_orientation(&moov(&bmff_box(b"CMT1", b"II*\0"))), None);
}

#[test]
fn a_boxs_size_may_be_64_bits_or_run_to_the_end_but_never_past_it() {
    let tiff = orientation_tiff(3);
    let wrap = |cmt1: &[u8]| bmff_box(b"moov", &bmff_uuid(cmt1));
    // A CMT1 box with the size field given, whatever it is.
    let cmt1 = |size: u32, extra: &[u8]| {
        let mut b = size.to_be_bytes().to_vec();
        b.extend_from_slice(b"CMT1");
        b.extend_from_slice(extra);
        b.extend_from_slice(&tiff);
        b
    };
    // Size 1: a 64-bit size follows the type.
    let big = cmt1(1, &(16 + tiff.len() as u64).to_be_bytes());
    assert_eq!(cr3_orientation(&wrap(&big)), Some(3));
    // Size 0: to the end of the enclosing box.
    assert_eq!(cr3_orientation(&wrap(&cmt1(0, &[]))), Some(3));
    // A size past the end of the enclosing box, or under the header's own.
    let past = cmt1(8 + tiff.len() as u32 + 1, &[]);
    assert_eq!(cr3_orientation(&wrap(&past)), None);
    for size in [2, 7] {
        assert_eq!(cr3_orientation(&wrap(&cmt1(size, &[]))), None, "{size}");
    }
    // A 64-bit size under its header's, past the end, or not all there.
    for size in [0u64, 15, 16 + tiff.len() as u64 + 1, u64::MAX] {
        let b = cmt1(1, &size.to_be_bytes());
        assert_eq!(cr3_orientation(&wrap(&b)), None, "{size}");
    }
    let mut cut = cmt1(1, &[]);
    cut.truncate(12);
    assert_eq!(cr3_orientation(&wrap(&cut)), None);
}

#[test]
fn a_file_cut_anywhere_is_read_without_a_panic() {
    let mut d = bmff_box(b"ftyp", b"crx \0\0\0\x01");
    d.extend_from_slice(&cr3_moov(6));
    let end = d.len();
    // `moov` has to be all there.
    for n in 0..=end {
        let want = (n == end).then_some(6);
        assert_eq!(cr3_orientation(&d[..n]), want, "cut at {n}");
        let _ = bmff::is_cr3(&d[..n]);
    }
}

#[test]
fn only_so_many_boxes_are_looked_at() {
    let free = bmff_box(b"free", &[]);
    // Each of the boxes before `moov`, `moov`, its `uuid` box and CMT1.
    let after = |before: usize| {
        let mut d = free.repeat(before);
        d.extend_from_slice(&cr3_moov(6));
        cr3_orientation(&d)
    };
    assert_eq!(after(BOXES - 3), Some(6));
    assert_eq!(after(BOXES - 2), None);
    assert_eq!(after(BOXES * 40), None);
}

#[test]
fn a_crw_needs_its_heap_signature() {
    let mut d = b"II\x1a\0\0\0HEAPCCDR".to_vec();
    d.extend_from_slice(&[0; 32]);
    assert!(matches!(raw::sniff(&d), raw::Head::Family(raw::Kind::Crw)));
    assert_eq!(detect(&d), Some(Format::Raw));
    d[6..14].copy_from_slice(b"HEAPXXXX");
    assert!(matches!(raw::sniff(&d), raw::Head::Other));
}

#[test]
fn a_cr3_is_an_iso_file_whose_major_brand_is_crx() {
    assert!(bmff::is_cr3(&bmff_box(b"ftyp", b"crx \0\0\0\x01")));
    // With compatible brands, or as a prefix of a file.
    assert!(bmff::is_cr3(&bmff_box(b"ftyp", b"crx \0\0\0\x01crx isom")));
    assert!(bmff::is_cr3(b"\0\0\0\x18ftypcrx \0\0\0\x01"));
    // Another major brand, the brand only compatible, another box first.
    assert!(!bmff::is_cr3(&bmff_box(b"ftyp", b"isom\0\0\0\x01")));
    assert!(!bmff::is_cr3(&bmff_box(b"ftyp", b"heic\0\0\0\x01crx ")));
    assert!(!bmff::is_cr3(&bmff_box(b"moov", b"crx \0\0\0\x01")));
    assert!(!bmff::is_cr3(&bmff_box(b"ftyp", b"CRX \0\0\0\x01")));
    // Too short to be the box it says.
    assert!(!bmff::is_cr3(b"\0\0\0\x18ftypcrx"));
    assert!(!bmff::is_cr3(b""));
    for size in [0u32, 1, 8, 15] {
        let mut d = bmff_box(b"ftyp", b"crx \0\0\0\x01");
        d[..4].copy_from_slice(&size.to_be_bytes());
        assert!(!bmff::is_cr3(&d), "size {size}");
    }
}

#[test]
fn a_raw_file_that_is_no_tiff_gives_every_preview() {
    let mut d = b"FUJIFILMCCD-RAW ".to_vec();
    let previews = [baseline(8, 8), baseline(16, 16), baseline(32, 32)];
    for p in &previews {
        d.extend_from_slice(p);
        d.extend_from_slice(&[0; 5]);
    }
    assert_eq!(detect(&d), Some(Format::Raw));
    let m = members(Format::Raw, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["preview-1.jpg", "preview-2.jpg", "preview-3.jpg"]
    );
    for (m, p) in m.iter().zip(&previews) {
        assert_eq!(&m.1, p);
    }
}

/// A camera RAW file made of a TIFF structure gives its previews, the
/// uncompressed one as a file of its own and the JPEG ones as they lie.
#[test]
fn a_dng_gives_its_jpeg_and_its_uncompressed_previews() {
    let jpeg = baseline(8, 8);
    // IFD0: a DNG with an uncompressed 2 by 1 RGB image; its SubIFD, a JPEG
    // interchange format.
    let rgb: Vec<Entry> = vec![
        (0x100, 4, 1, V::Inline(2)),
        (0x101, 4, 1, V::Inline(1)),
        (0x102, 3, 3, V::Out(vec![8, 0, 8, 0, 8, 0])),
        (0x103, 3, 1, V::Inline(1)),
        (0x106, 3, 1, V::Inline(2)),
        (0x111, 4, 1, V::Data(0)),
        (0x115, 3, 1, V::Inline(3)),
        (0x117, 4, 1, V::Inline(6)),
        (0x14A, 4, 1, V::Ifd(1)),
        (0xC612, 1, 4, V::Inline(0x0000_0401)),
    ];
    let sub: Vec<Entry> = vec![
        (0x201, 4, 1, V::Data(1)),
        (0x202, 4, 1, V::Inline(jpeg.len() as u32)),
    ];
    let d = tiff(&[rgb, sub], &[&[10, 20, 30, 40, 50, 60], &jpeg]);
    assert_eq!(detect(&d), Some(Format::Tiff));
    let m = members(Format::Tiff, &d);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["preview-1.tif", "preview-2.jpg"]
    );
    assert_eq!(m[1].1, jpeg);
    let own = ifds(&m[0].1, 1 << 20);
    assert_eq!((own[0].width, own[0].height), (Some(2), Some(1)));
    assert_eq!(own[0].bits, [8, 8, 8]);
    let (at, len) = own[0].chunks[0];
    assert_eq!(
        &m[0].1[at as usize..(at + len) as usize],
        &[10, 20, 30, 40, 50, 60]
    );
}

/// A maker's name beside a SubIFD and no preview is a plain TIFF: its
/// directories are pictures, not its previews.
#[test]
fn a_tiff_with_a_makers_name_and_no_preview_is_read_as_a_plain_tiff() {
    // Directory 0 has a Make of "CANON" and a SubIFDs tag, and is LZW, which
    // is no preview of the kind read; directory 1 is a page.
    let lzw = |mut e: Vec<Entry>| {
        e.iter_mut().find(|e| e.0 == 0x103).unwrap().3 = V::Inline(5);
        e
    };
    let mut first = lzw(grey(1, 1, 0, 1));
    first.push((0x10F, 2, 6, V::Out(b"CANON\0".to_vec())));
    first.push((0x14A, 4, 1, V::Ifd(1)));
    first.sort_by_key(|e| e.0);
    let f = tiff(&[first, lzw(grey(1, 1, 1, 1))], &[&[1], &[2]]);
    assert_eq!(detect(&f), Some(Format::Tiff));
    let m = members(Format::Tiff, &f);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["ifd-1.tif"]
    );
    // With a preview of the kind read, it is a camera file, and the
    // previews are its members.
    let mut first = grey(1, 1, 0, 1);
    first.push((0x10F, 2, 6, V::Out(b"CANON\0".to_vec())));
    first.push((0x14A, 4, 1, V::Ifd(1)));
    first.sort_by_key(|e| e.0);
    let f = tiff(&[first, lzw(grey(1, 1, 1, 1))], &[&[1], &[2]]);
    let m = members(Format::Tiff, &f);
    assert_eq!(
        m.iter().map(|m| m.0.as_str()).collect::<Vec<_>>(),
        ["preview-1.tif"]
    );
}
