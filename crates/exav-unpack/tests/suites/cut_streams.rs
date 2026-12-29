//! A stream cut short gives up what the reference decoder gives up.
//!
//! `bzip2 -dc`, `xz -dc` and Python's `bz2` and `lzma` write every byte they can
//! decode from a stream whose end is missing, then report the cut. An extractor
//! that holds back more than they do shows a scan less than the file has: the
//! payload at the end of a stream is the one a truncation puts at the cut.

use exav_unpack::{Budget, Entry, Format, Limits, extract};
use std::io::Write;

/// A text that compresses, so the string is not in the compressed bytes.
fn payload() -> Vec<u8> {
    let mut v = b"filler to put the payload at the end ".repeat(30);
    v.extend([exav_unpack::eicar(), b"\n"].concat().repeat(8));
    v
}

fn decoded(format: Format, blob: &[u8]) -> Vec<u8> {
    let mut budget = Budget::new(Limits::default());
    match extract(format, &blob, &mut budget) {
        Ok(entries) => entries.into_iter().flat_map(|e: Entry| e.data).collect(),
        Err(_) => Vec::new(),
    }
}

fn finds_the_payload(out: &[u8]) -> bool {
    let eicar = exav_unpack::eicar();
    out.windows(eicar.len()).any(|w| w == eicar)
}

fn bzip2(data: &[u8]) -> Vec<u8> {
    let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::new(9));
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

#[test]
fn a_bzip2_stream_cut_inside_its_trailer_still_gives_its_last_block() {
    let data = payload();
    let bz = bzip2(&data);
    assert!(!bz.windows(68).any(|w| w == exav_unpack::eicar()));
    assert!(
        finds_the_payload(&decoded(Format::Bzip2, &bz)),
        "the whole stream"
    );
    // The trailer is ten bytes: the end magic and the combined checksum.
    for cut in 1..=9 {
        let out = decoded(Format::Bzip2, &bz[..bz.len() - cut]);
        assert!(
            finds_the_payload(&out),
            "cut {cut} bytes short: {} bytes out",
            out.len()
        );
    }
}

#[test]
fn a_later_bzip2_stream_that_is_cut_short_is_scanned_as_far_as_it_goes() {
    let benign = bzip2(&b"nothing to see here ".repeat(50));
    let mut cut = bzip2(&payload());
    cut.truncate(cut.len() - 5);
    let both = [benign.as_slice(), &cut].concat();
    assert!(
        finds_the_payload(&decoded(Format::Bzip2, &both)),
        "the second stream was read as far as the first"
    );
    // Whole, the two streams give both.
    let whole = [benign.as_slice(), &bzip2(&payload())].concat();
    assert!(finds_the_payload(&decoded(Format::Bzip2, &whole)));
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut w =
        lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::with_preset(6)).unwrap();
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

/// Words, so that the stream is compressed and its end carries real symbols,
/// and the string at the very end.
fn words_then_payload() -> Vec<u8> {
    let mut x: u32 = 0x1234_5678;
    let mut v = Vec::new();
    while v.len() < 30_000 {
        for _ in 0..(3 + x % 7) {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            v.push(b'a' + (x % 16) as u8);
        }
        v.push(b' ');
    }
    v.extend_from_slice(exav_unpack::eicar());
    v
}

/// The decoder reads ahead of what it writes, so the last bytes it could decode
/// from what it was given wait in it for input that is not there; `xz -dc` and
/// Python's `lzma` write them. This stream is cut at the shortest length at
/// which they have written the whole of the string at its end (generated with
/// Python: 30,000 bytes of words, then the string, `lzma.compress`, then a
/// binary search for the cut).
#[test]
fn an_xz_stream_cut_gives_what_xz_writes() {
    // Masked: a scanner that reads a cut stream as `xz -dc` does finds the
    // string in it.
    let blob = exav_unpack::read_fixture(&format!(
        "{}/tests/fixtures/xz/cut_where_xz_has_written_the_payload.xz",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let out = decoded(Format::Xz, &blob);
    assert!(finds_the_payload(&out), "{} bytes out", out.len());
}

/// A cut anywhere gives a prefix of the whole, and at least what a
/// straightforward decoder gives.
#[test]
fn an_xz_stream_cut_anywhere_gives_a_prefix_of_the_whole() {
    let data = words_then_payload();
    let blob = xz(&data);
    assert!(
        finds_the_payload(&decoded(Format::Xz, &blob)),
        "the whole stream"
    );
    for cut in 1..=400 {
        let got = decoded(Format::Xz, &blob[..blob.len() - cut]);
        assert!(
            data.starts_with(&got),
            "cut {cut}: {} bytes that are not the stream's",
            got.len()
        );
    }
}

/// An lzip file of `data` with no trailer, so that a cut of it is a cut of the
/// LZMA stream.
#[cfg(feature = "lzip")]
fn lzip_without_trailer(data: &[u8]) -> Vec<u8> {
    // 0x17: a dictionary of 2^23 bytes, as the preset below has.
    let mut file = b"LZIP\x01\x17".to_vec();
    let mut w = lzma_rust2::LzmaWriter::new_no_header(
        Vec::new(),
        &lzma_rust2::LzmaOptions::with_preset(6),
        true,
    )
    .unwrap();
    w.write_all(data).unwrap();
    file.extend(w.finish().unwrap());
    file
}

/// The symbols of the last bytes a decoder was given wait in it for input
/// that is not there; an lzip stream cut inside its end marker gives them, as
/// `xz -dc` does for the same stream, and a cut anywhere gives a prefix of the
/// whole.
#[cfg(feature = "lzip")]
#[test]
fn an_lzip_stream_cut_inside_its_end_marker_gives_its_last_bytes() {
    let data = words_then_payload();
    let blob = lzip_without_trailer(&data);
    for cut in 1..=3 {
        let got = decoded(Format::Lzip, &blob[..blob.len() - cut]);
        assert!(data.starts_with(&got), "cut {cut}");
        assert!(
            finds_the_payload(&got),
            "cut {cut}: {} bytes out",
            got.len()
        );
    }
    for cut in 4..=400 {
        let got = decoded(Format::Lzip, &blob[..blob.len() - cut]);
        assert!(data.starts_with(&got), "cut {cut}");
    }
}

#[cfg(feature = "lzma")]
fn lzma_alone(data: &[u8]) -> Vec<u8> {
    let mut w = lzma_rust2::LzmaWriter::new_use_header(
        Vec::new(),
        &lzma_rust2::LzmaOptions::with_preset(6),
        None,
    )
    .unwrap();
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

/// What reading the stream of an LZMA-alone file gives: the bytes, and whether
/// the error it ends in says content was left undecoded.
#[cfg(feature = "lzma")]
fn read_lzma_alone(blob: &[u8]) -> (Vec<u8>, Option<bool>) {
    use exav_unpack::{Member, decode_error_hides_content, walk};
    let mut out = (Vec::new(), None);
    let mut visit = |_: &exav_unpack::MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        if let Some(Member::Stream(r)) = m {
            let mut data = Vec::new();
            let end = r
                .read_to_end(&mut data)
                .err()
                .map(|e| decode_error_hides_content(&e));
            out = (data, end);
        }
        None::<()>
    };
    let _ = walk(
        Format::Lzma,
        &blob,
        &mut Budget::new(Limits::default()),
        &mut visit,
    );
    out
}

/// An LZMA-alone file that is cut gives its last bytes, as `xz -dc` does, and
/// what it gives is a prefix of the whole. The error it ends in says that the
/// rest is absent, as for gzip, bzip2 and xz: nothing in the file is unread.
#[cfg(feature = "lzma")]
#[test]
fn an_lzma_alone_stream_cut_short_hides_nothing() {
    let data = words_then_payload();
    let blob = lzma_alone(&data);
    assert_eq!(read_lzma_alone(&blob), (data.clone(), None), "whole");
    for cut in [1, 2, 3, 5, 20, 100, 400] {
        let (got, end) = read_lzma_alone(&blob[..blob.len() - cut]);
        assert!(data.starts_with(&got), "cut {cut}");
        assert_eq!(
            end,
            Some(false),
            "cut {cut}: {} bytes, error {end:?}",
            got.len()
        );
    }
    // Cut inside the end marker: every byte of the content is still there.
    for cut in 1..=3 {
        let (got, _) = read_lzma_alone(&blob[..blob.len() - cut]);
        assert!(
            finds_the_payload(&got),
            "cut {cut}: {} bytes out",
            got.len()
        );
    }
}
