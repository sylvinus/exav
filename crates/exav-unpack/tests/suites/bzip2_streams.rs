//! A bzip2 file can hold several streams one after another (`pbzip2` writes one
//! per block). Each stream says where it ends, and the next one starts there.

use exav_unpack::{Budget, ByteSource, Format, Limits, Member, MemberMeta, walk};
use std::borrow::Cow;
use std::cell::Cell;
use std::io::Write;

/// Bytes of a fixed seed that no compressor can shrink.
fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

fn bzip2_level(data: &[u8], level: u32) -> Vec<u8> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(level));
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

fn bzip2(data: &[u8]) -> Vec<u8> {
    bzip2_level(data, 9)
}

/// What the content of `src` reads as, and the error the read ends in.
fn read_all(src: &dyn ByteSource) -> (Vec<u8>, Option<std::io::Error>) {
    let mut out = (Vec::new(), None);
    let mut visit = |_: &MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        if let Some(Member::Stream(r)) = m {
            let mut data = Vec::new();
            let end = r.read_to_end(&mut data).err();
            out = (data, end);
        }
        None::<()>
    };
    let _ = walk(
        Format::Bzip2,
        src,
        &mut Budget::new(Limits::default()),
        &mut visit,
    );
    out
}

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A text that compresses, with the test string at its end.
fn payload() -> Vec<u8> {
    let mut v = b"filler to put the payload at the end ".repeat(30);
    v.extend(exav_unpack::eicar());
    v
}

#[test]
fn streams_one_after_another_give_their_content_in_order() {
    let parts = [
        noise(120_000, 1),
        b"second".to_vec(),
        Vec::new(),
        noise(30_000, 2),
        payload(),
    ];
    let file: Vec<u8> = parts.iter().flat_map(|p| bzip2(p)).collect();
    let (got, end) = read_all(&file.as_slice());
    assert!(end.is_none(), "{end:?}");
    assert!(got == parts.concat(), "{} bytes out", got.len());
}

/// The decoder reads ahead of a stream by as much as its largest block can
/// take, which is the streams after it when they are as long as that: it has
/// them in its buffer when it reads the end of the stream, and none of them is
/// the stream's.
#[test]
fn streams_longer_than_the_read_ahead_are_read_to_their_end() {
    // Level 1 reads ahead by about 300,000 bytes.
    let parts: Vec<Vec<u8>> = (1..=4).map(|i| noise(200_000, i)).collect();
    let file: Vec<u8> = parts.iter().flat_map(|p| bzip2_level(p, 1)).collect();
    let (got, end) = read_all(&file.as_slice());
    assert!(end.is_none(), "{end:?}");
    assert!(got == parts.concat(), "{} bytes out", got.len());
}

/// A source that counts the bytes read from it, a search for a header
/// excepted.
struct Counting<'a> {
    data: &'a [u8],
    served: Cell<usize>,
}

impl ByteSource for Counting<'_> {
    fn len(&self) -> usize {
        self.data.len()
    }

    fn window(&self, off: usize, len: usize) -> Cow<'_, [u8]> {
        let w = ByteSource::window(self.data, off, len);
        self.served.set(self.served.get() + w.len());
        w
    }

    fn find(&self, needle: &[u8], from: usize, to: usize) -> Option<usize> {
        ByteSource::find(self.data, needle, from, to)
    }

    fn identity(&self) -> (usize, usize) {
        ByteSource::identity(self.data)
    }
}

/// The decoder of a stream reads ahead by as much as its largest block can
/// take, 2 MB at the largest: if it read that after each of many small
/// streams, a file of them would cost what it is not.
#[test]
fn many_small_streams_cost_the_bytes_they_are() {
    // Level 1: an encoder at level 9 takes a millisecond to set up.
    let file: Vec<u8> = (0..2000u32)
        .flat_map(|i| bzip2_level(&i.to_le_bytes(), 1))
        .collect();
    let src = Counting {
        data: &file,
        served: Cell::new(0),
    };
    let (got, end) = read_all(&src);
    assert!(end.is_none(), "{end:?}");
    assert_eq!(got.len(), 8000);
    assert!(
        src.served.get() <= 2 * file.len(),
        "{} bytes read of {}",
        src.served.get(),
        file.len()
    );
}

/// Bytes that look like the start of a stream, over and over, are tried one
/// after the other, each for the bytes up to the next, not for what is left.
#[test]
fn headers_that_start_no_stream_cost_the_bytes_they_are() {
    let file = b"BZh91AY&SY".repeat(20_000);
    let src = Counting {
        data: &file,
        served: Cell::new(0),
    };
    let (got, _) = read_all(&src);
    assert!(got.is_empty());
    assert!(
        src.served.get() <= 8 * file.len(),
        "{} bytes read of {}",
        src.served.get(),
        file.len()
    );
}

/// A stream that a search finds, after bytes that are no stream, and that a
/// header in its data cuts, has content after the header that was not read,
/// and that is reported: the read ends in an error that says content is left.
#[test]
fn a_stream_after_junk_cut_by_a_header_in_its_data_is_reported() {
    let (_, forged) = stream_with_a_header_inside();
    let file = [bzip2(b"before "), b"junk".to_vec(), forged].concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"before ");
    let end = end.expect("what is after the header in the stream was not read");
    assert!(exav_unpack::decode_error_hides_content(&end), "{end}");
    // The same with the bytes of a stream's start, a header and a block's magic,
    // and another header after them: the stream is cut by it.
    let file = [bzip2(b"before "), b"junk BZh91AY&SY BZh9 more".to_vec()].concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"before ");
    let end = end.expect("a stream start cut by a header");
    assert!(exav_unpack::decode_error_hides_content(&end), "{end}");
}

/// Headers that start no stream, after bytes that are not one, say nothing:
/// between a header and the next there are too few bytes for the stream they
/// would start to have a header's and a magic's.
#[test]
fn junk_with_headers_that_start_no_stream_after_a_stream_says_nothing() {
    for junk in [
        &b"xx BZh9BZh9 xx"[..],
        b"\0\0BZh9BZh9",
        b"xxBZh9",
        b"xx BZh9BZh9BZh9BZh9",
    ] {
        let file = [bzip2(b"one"), junk.to_vec()].concat();
        let (got, end) = read_all(&file.as_slice());
        assert_eq!(got, b"one");
        assert!(end.is_none(), "{junk:?}: {end:?}");
    }
}

/// A header right after a stream, with nothing after it, is the start of a
/// stream that is cut short: reported, as one that does not hide content.
#[test]
fn a_header_right_after_a_stream_is_a_stream_cut_short() {
    let file = [bzip2(b"one"), b"BZh9BZh9".to_vec()].concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"one");
    let end = end.expect("a stream cut short");
    assert_eq!(end.kind(), std::io::ErrorKind::UnexpectedEof);
    assert!(!exav_unpack::decode_error_hides_content(&end));
}

/// A block whose CRC is `BZh9`: the stream has what a stream starts with
/// inside its compressed data, at a byte boundary. The last four bytes were
/// chosen for that.
fn stream_with_a_header_inside() -> (Vec<u8>, Vec<u8>) {
    let mut data = b"A block whose CRC is the four bytes of a stream header, so that a search \
                     for one finds it inside the compressed data. "
        .to_vec();
    data.extend([60, 200, 183, 190]);
    let stream = bzip2(&data);
    assert_eq!(&stream[10..14], b"BZh9", "the crafted block CRC");
    (data, stream)
}

#[test]
fn a_header_inside_compressed_data_is_not_a_stream_start() {
    let (data, stream) = stream_with_a_header_inside();
    let (got, end) = read_all(&stream.as_slice());
    assert!(end.is_none(), "{end:?}");
    assert!(got == data);
    // With streams on both sides of it.
    let (first, last) = (bzip2(b"before "), bzip2(b" after"));
    let file = [first, stream, last].concat();
    let (got, end) = read_all(&file.as_slice());
    assert!(end.is_none(), "{end:?}");
    assert!(got == [b"before ".as_slice(), &data, b" after"].concat());
}

/// The block magic of the first block, damaged.
fn damaged(mut stream: Vec<u8>) -> Vec<u8> {
    stream[5] ^= 0xFF;
    stream
}

#[test]
fn a_damaged_first_stream_still_lets_the_search_find_the_next() {
    let file = [damaged(bzip2(&noise(5000, 3))), bzip2(&payload())].concat();
    let (got, end) = read_all(&file.as_slice());
    assert!(has(&got, exav_unpack::eicar()), "{} bytes out", got.len());
    // And the damage is not lost.
    let end = end.expect("the damage is reported");
    assert!(exav_unpack::decode_error_hides_content(&end), "{end}");
}

#[test]
fn a_damaged_stream_between_two_gives_both() {
    let file = [
        bzip2(b"first, "),
        damaged(bzip2(&noise(5000, 4))),
        bzip2(b" last"),
    ]
    .concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"first,  last");
    let end = end.expect("the damage is reported");
    assert!(exav_unpack::decode_error_hides_content(&end), "{end}");
}

#[test]
fn bytes_after_the_last_stream_are_ignored() {
    let file = [bzip2(b"one"), bzip2(b"two"), b"trailing bytes".to_vec()].concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"onetwo");
    assert!(end.is_none(), "{end:?}");
    // Between streams, too.
    let file = [
        bzip2(b"one"),
        b"\0\0\0 and some bytes".to_vec(),
        bzip2(b"two"),
    ]
    .concat();
    let (got, end) = read_all(&file.as_slice());
    assert_eq!(got, b"onetwo");
    assert!(end.is_none(), "{end:?}");
}
