//! NSIS installer extraction: real-sample robustness + synthetic-payload recovery.
use exav_unpack::tree::ReasonKind;
use exav_unpack::{Budget, Format, Limits, detect, extract};

/// A real NSIS installer (PE stub + NSIS firstheader + compressed data block).
/// Its blocks use NSIS's modified bzip2, and every one of them decodes. It is
/// real malware, so it is **gitignored (not committed)**, kept locally in an
/// AES ZIP (`../README.md`); the tests skip when it's absent (fresh clone /
/// CI). sha256 provenance is in `fixtures/nsis/README.md`.
fn real_nsis() -> Option<Vec<u8>> {
    super::real_sample("nsis/real-malware-modbzip2.exe")
}

#[test]
fn real_sample_is_detected_as_nsis() {
    let Some(data) = real_nsis() else { return };
    assert_eq!(detect(&data), Some(Format::Nsis));
}

#[test]
fn real_sample_decodes_every_block() {
    let Some(data) = real_nsis() else { return };
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Nsis, &data, &mut budget).expect("must not fail the scan");
    assert!(!entries.is_empty(), "expected members");
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "every block decodes: {:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.unsupported))
            .collect::<Vec<_>>()
    );
}

#[test]
fn synthetic_deflate_block_recovers_marker() {
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    // Build a minimal non-solid NSIS: MZ stub + firstheader + one raw-deflate
    // block carrying MALWARETEST.
    let sig: [u8; 16] = [
        0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's',
        b't',
    ];
    let payload = b"MALWARETEST hidden in an NSIS deflate block";
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(payload).unwrap();
    let deflate = enc.finish().unwrap();

    let mut blob = Vec::new();
    blob.extend_from_slice(b"MZ");
    blob.extend_from_slice(&[0u8; 62]);
    blob.extend_from_slice(&0u32.to_le_bytes()); // firstheader flags
    blob.extend_from_slice(&sig); // siginfo
    blob.extend_from_slice(&0u32.to_le_bytes()); // header_size

    // archive_size: from the firstheader through the CRC-32 after the data.
    blob.extend_from_slice(&((0x1c + 4 + deflate.len() + 4) as u32).to_le_bytes());
    let size_word = (deflate.len() as u32) | 0x8000_0000; // compressed block
    blob.extend_from_slice(&size_word.to_le_bytes());
    blob.extend_from_slice(&deflate);
    blob.extend_from_slice(&0u32.to_le_bytes()); // CRC-32

    assert_eq!(detect(&blob), Some(Format::Nsis));
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.data.windows(11).any(|w| w == b"MALWARETEST")),
        "MALWARETEST must be recovered"
    );
}

/// An installer after a stub: the firstheader and one block of `data`, stored
/// or raw deflate, then `pad` bytes that are no part of it.
fn installer_with_block(data: &[u8], compressed: bool, pad: usize) -> Vec<u8> {
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;
    let sig: [u8; 16] = [
        0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's',
        b't',
    ];
    let block = if compressed {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    } else {
        data.to_vec()
    };
    let mut blob = b"MZ".to_vec();
    blob.extend_from_slice(&[0u8; 62]);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&sig);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&((0x1c + 4 + block.len() + 4) as u32).to_le_bytes());
    let flag = if compressed { 0x8000_0000 } else { 0 };
    blob.extend_from_slice(&(block.len() as u32 | flag).to_le_bytes());
    blob.extend_from_slice(&block);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.resize(blob.len() + pad, 0x90);
    blob
}

/// An installer is read from the firstheader on, whatever the size of the
/// object: one far over `--max-object-bytes` is read as it is held, and only
/// a data block that is over it is a limit.
#[test]
fn an_installer_past_the_object_limit_is_read_where_its_data_is() {
    use exav_unpack::source::BlockCache;
    use std::io::Cursor;
    let read = |blob: Vec<u8>| {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 64 * 1024;
        let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 16 * 4096).unwrap();
        extract(Format::Nsis, &cache, &mut Budget::new(limits))
    };
    let payload = b"MALWARETEST hidden in an NSIS deflate block";
    let blob = installer_with_block(payload, true, 1 << 20);
    assert_eq!(detect(&blob), Some(Format::Nsis));
    let entries = read(blob).expect("read where the data is");
    assert!(
        entries
            .iter()
            .any(|e| e.data.windows(11).any(|w| w == b"MALWARETEST")),
        "MALWARETEST must be recovered"
    );
}

/// A non-solid installer: the firstheader, then each of `blocks` (compressed or
/// stored, as flagged) as `[u32 size][data]`, then `pad` bytes that are no part
/// of it.
fn nonsolid_installer(blocks: &[(bool, &[u8])], pad: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for (compressed, block) in blocks {
        let flag = if *compressed { 0x8000_0000 } else { 0 };
        data.extend_from_slice(&(block.len() as u32 | flag).to_le_bytes());
        data.extend_from_slice(block);
    }
    solid_installer(&data, pad)
}

/// A member a walk gave.
struct Block {
    name: String,
    bytes: Vec<u8>,
    streamed: bool,
    range: Option<(u64, u64)>,
    unsupported: Option<&'static str>,
    reason_kind: Option<ReasonKind>,
}

/// Every member a walk of `src` hands over, read in full.
fn read_blocks(
    src: &dyn exav_unpack::source::ByteSource,
    limit: u64,
) -> Result<Vec<Block>, exav_unpack::LimitHit> {
    use exav_unpack::{Member, walk};
    let mut limits = Limits::default();
    limits.max_buffer_bytes = limit;
    let mut blocks = Vec::new();
    let mut visit = |meta: &exav_unpack::MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        let mut bytes = Vec::new();
        let streamed = matches!(m, Some(Member::Stream(_)));
        match m {
            Some(Member::Stream(r)) => {
                r.read_to_end(&mut bytes).expect("the stream decodes");
            }
            Some(Member::Bytes(b)) => bytes = b,
            None => {}
        }
        blocks.push(Block {
            name: meta.name.clone(),
            bytes,
            streamed,
            range: meta.range,
            unsupported: meta.unsupported,
            reason_kind: meta.reason_kind,
        });
        None::<()>
    };
    walk(Format::Nsis, src, &mut Budget::new(limits), &mut visit)?;
    Ok(blocks)
}

/// A stored block over `--max-object-bytes` is read from where it lies and
/// handed over as a stream, as the member of another format that is stored is.
#[test]
fn a_stored_block_past_the_object_limit_is_read_where_it_lies() {
    use exav_unpack::source::BlockCache;
    use std::io::Cursor;
    const LIMIT: u64 = 64 * 1024;
    let mut content = noise(100 * 1024);
    content.extend_from_slice(b"MALWARETEST at the end of a long stored block");
    let blob = nonsolid_installer(&[(false, b"small"), (false, &content)], 1 << 20);
    assert_eq!(detect(&blob), Some(Format::Nsis));
    let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 16 * 4096).unwrap();
    let blocks = read_blocks(&cache, LIMIT).expect("a stored block over the limit is read");
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].name, "nsis-1");
    assert!(!blocks[0].streamed);
    assert_eq!(blocks[0].bytes, b"small");
    assert_eq!(blocks[1].name, "nsis-2");
    assert!(blocks[1].streamed);
    assert_eq!(blocks[1].bytes, content);
    assert_eq!(blocks[1].unsupported, None);
    let (offset, len) = blocks[1].range.expect("named by its range");
    assert_eq!(len, content.len() as u64);
    assert_eq!(offset, (2 + 62 + 0x1c + 4 + 5 + 4) as u64);
}

/// A compressed block that decodes to more than `--max-object-bytes` is decoded
/// as it is read and handed over as a stream, whatever the codec, and the blocks
/// after it are read.
#[test]
fn a_compressed_block_past_the_object_limit_is_read_as_it_decodes() {
    use exav_unpack::source::BlockCache;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::{Cursor, Write};
    const LIMIT: u64 = 64 * 1024;
    let mut content = noise(150 * 1024);
    content.extend_from_slice(b"MALWARETEST at the end of a long block");
    content.extend_from_slice(&noise(1000));

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&content).unwrap();
    let deflate = enc.finish().unwrap();

    let mut opts = lzma_rust2::LzmaOptions::with_preset(6);
    opts.dict_size = LIMIT as u32;
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, true).unwrap();
    let mut lzma = vec![w.props()];
    lzma.extend_from_slice(&opts.dict_size.to_le_bytes());
    w.write_all(&content).unwrap();
    lzma.extend(w.finish().unwrap());

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(b"a small block after it").unwrap();
    let small = enc.finish().unwrap();

    for (codec, block) in [("deflate", deflate), ("lzma", lzma)] {
        assert!(
            block.len() as u64 > LIMIT,
            "{codec}: the block is over the limit"
        );
        let blob = nonsolid_installer(&[(true, &small), (true, &block), (true, &small)], 1 << 20);
        assert_eq!(detect(&blob), Some(Format::Nsis), "{codec}");
        let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 16 * 4096).unwrap();
        let blocks = read_blocks(&cache, LIMIT).unwrap_or_else(|e| panic!("{codec}: {e:?}"));
        assert_eq!(blocks.len(), 3, "{codec}");
        assert_eq!(blocks[1].name, "nsis-2", "{codec}");
        assert!(blocks[1].streamed, "{codec}");
        assert_eq!(blocks[1].bytes, content, "{codec}");
        assert_eq!(blocks[1].unsupported, None, "{codec}");
        for i in [0, 2] {
            assert_eq!(blocks[i].bytes, b"a small block after it", "{codec} {i}");
            assert!(!blocks[i].streamed, "{codec} {i}");
        }
    }
}

/// A block of LZMA whose declared dictionary is more than a member may be held
/// at is read whole when it is under 64 MiB; over that and the limit it is read
/// as far as the limit and said to be cut there, as a solid one is.
#[test]
fn an_lzma_block_with_a_dictionary_past_64_mib_and_the_limit_is_cut_and_said() {
    use std::io::Write;
    const LIMIT: u64 = 64 * 1024;
    let content = noise(150 * 1024);
    let mut opts = lzma_rust2::LzmaOptions::with_preset(6);
    opts.dict_size = 1 << 20;
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, true).unwrap();
    let mut block = vec![w.props()];
    block.extend_from_slice(&opts.dict_size.to_le_bytes());
    w.write_all(&content).unwrap();
    block.extend(w.finish().unwrap());
    // Declared as it was made, a megabyte: over the limit and not over 64 MiB.
    let blob = nonsolid_installer(&[(true, &block)], 0);
    let blocks = read_blocks(&blob, LIMIT).unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].streamed);
    assert_eq!(blocks[0].bytes, content);
    assert_eq!(blocks[0].unsupported, None);
    // Declared as 128 MiB, which the stream does not need: cut.
    block[1..5].copy_from_slice(&(128u32 << 20).to_le_bytes());
    let blob = nonsolid_installer(&[(true, &block)], 0);
    let blocks = read_blocks(&blob, LIMIT).unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(!blocks[0].streamed);
    assert_eq!(blocks[0].bytes, content[..LIMIT as usize]);
    assert_eq!(blocks[0].reason_kind, Some(ReasonKind::OVER_SIZE));
    let why = blocks[0].unsupported.expect("said");
    assert!(
        why.contains("dictionary") && why.contains("--max-object-bytes"),
        "{why}"
    );
}

/// A solid installer: the firstheader, then `stream` as the whole data block.
fn solid_installer(stream: &[u8], pad: usize) -> Vec<u8> {
    let sig: [u8; 16] = [
        0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's',
        b't',
    ];
    let mut blob = b"MZ".to_vec();
    blob.extend_from_slice(&[0u8; 62]);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&sig);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&((0x1c + stream.len() + 4) as u32).to_le_bytes());
    blob.extend_from_slice(stream);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.resize(blob.len() + pad, 0x90);
    blob
}

/// Bytes that do not compress: what a solid stream's compressed data is made
/// of once it is as long as the content it holds.
fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x2545_f491_4f6c_dd1du64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// What a walk of `src` hands over in `nsis-solid`, read in full: the member's
/// bytes, and the other members it gave.
fn read_solid(
    src: &dyn exav_unpack::source::ByteSource,
    limit: u64,
) -> Result<(Vec<u8>, Vec<String>), exav_unpack::LimitHit> {
    use exav_unpack::{Member, walk};
    let mut limits = Limits::default();
    limits.max_buffer_bytes = limit;
    let (mut solid, mut others) = (Vec::new(), Vec::new());
    let mut visit = |meta: &exav_unpack::MemberMeta, m: Option<Member<'_>>, _: &mut Budget| {
        match (meta.name.as_str(), m) {
            ("nsis-solid", Some(Member::Stream(r))) => {
                r.read_to_end(&mut solid).expect("the stream decodes");
            }
            (name, _) => others.push(name.to_string()),
        }
        None::<()>
    };
    walk(Format::Nsis, src, &mut Budget::new(limits), &mut visit)?;
    Ok((solid, others))
}

/// A solid stream is decoded as it is read from the installer, and handed over
/// as it is decoded: neither the data block nor what it decodes to is held
/// whole, so one longer than `--max-object-bytes` is read to its end. The
/// marker is past the limit in the decoded stream, and the data block is over
/// the limit in the installer.
#[test]
fn a_solid_stream_past_the_object_limit_is_read_as_it_decodes() {
    use exav_unpack::source::BlockCache;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::{Cursor, Write};
    const LIMIT: u64 = 64 * 1024;
    let mut content = noise(150 * 1024);
    content.extend_from_slice(b"MALWARETEST at the end of a long solid stream");
    content.extend_from_slice(&noise(1000));

    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(&content).unwrap();
    let deflate = enc.finish().unwrap();

    // NSIS's LZMA: the properties, a dictionary size, then the raw stream. The
    // dictionary is as large as the limit allows, and no larger.
    let mut opts = lzma_rust2::LzmaOptions::with_preset(6);
    opts.dict_size = LIMIT as u32;
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, true).unwrap();
    let mut lzma = vec![w.props()];
    lzma.extend_from_slice(&opts.dict_size.to_le_bytes());
    w.write_all(&content).unwrap();
    lzma.extend(w.finish().unwrap());

    for (codec, stream) in [("deflate", deflate), ("lzma", lzma)] {
        assert!(
            stream.len() as u64 > LIMIT,
            "{codec}: the data is over the limit"
        );
        let blob = solid_installer(&stream, 1 << 20);
        assert_eq!(detect(&blob), Some(Format::Nsis), "{codec}");
        let cache = BlockCache::with_sizes(Cursor::new(blob), 4096, 16 * 4096).unwrap();
        let (solid, others) =
            read_solid(&cache, LIMIT).unwrap_or_else(|e| panic!("{codec}: {e:?}"));
        assert!(others.is_empty(), "{codec}: {others:?}");
        assert_eq!(solid, content, "{codec}");
    }
}

/// An LZMA stream whose declared dictionary is more than a member may be held at
/// is read whole when it is under 64 MiB; over that and the limit it is read as
/// far as the limit and said to be cut there: past it, what the stream refers
/// back to is not what the clamped dictionary holds.
#[test]
fn a_solid_lzma_stream_with_a_dictionary_past_64_mib_and_the_limit_is_cut_and_said() {
    use std::io::Write;
    const LIMIT: u64 = 64 * 1024;
    let content = noise(150 * 1024);
    let mut opts = lzma_rust2::LzmaOptions::with_preset(6);
    opts.dict_size = 1 << 20;
    let mut w = lzma_rust2::LzmaWriter::new_no_header(Vec::new(), &opts, true).unwrap();
    let mut stream = vec![w.props()];
    stream.extend_from_slice(&opts.dict_size.to_le_bytes());
    w.write_all(&content).unwrap();
    stream.extend(w.finish().unwrap());
    // Declared as it was made, a megabyte: over the limit and not over 64 MiB.
    let blocks = read_blocks(&solid_installer(&stream, 0), LIMIT).unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].streamed);
    assert_eq!(blocks[0].bytes, content);
    assert_eq!(blocks[0].unsupported, None);
    // Declared as 128 MiB, which the stream does not need: cut.
    stream[1..5].copy_from_slice(&(128u32 << 20).to_le_bytes());
    let blob = solid_installer(&stream, 0);
    let mut limits = Limits::default();
    limits.max_buffer_bytes = LIMIT;
    let entries = extract(Format::Nsis, &blob, &mut Budget::new(limits)).unwrap();
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(entries[0].data, content[..LIMIT as usize]);
    assert_eq!(entries[0].reason_kind, Some(ReasonKind::OVER_SIZE));
    let why = entries[0].unsupported.expect("said");
    assert!(
        why.contains("dictionary") && why.contains("--max-object-bytes"),
        "{why}"
    );
}

#[test]
fn truncated_and_garbage_do_not_panic() {
    let mut budget = Budget::new(Limits::default());

    // Truncated real sample (header present, data block cut short), only when
    // the gitignored sample is present locally.
    if let Some(data) = real_nsis() {
        let truncated = &data[..data.len() / 3];
        let _ = extract(Format::Nsis, &truncated, &mut budget);
    }

    // Signature with no valid firstheader following.
    let mut junk = b"MZ".to_vec();
    junk.extend_from_slice(&[0u8; 4]);
    junk.extend_from_slice(&[
        0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's',
        b't',
    ]);
    let mut budget = Budget::new(Limits::default());
    let _ = extract(Format::Nsis, &junk, &mut budget);

    // Pure garbage that isn't NSIS at all.
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Nsis, b"not an nsis file at all", &mut budget).unwrap();
    assert!(entries.is_empty());
}

/// A non-solid installer's blocks are walked to the end of its data. A count of
/// blocks of its own ended the walk at 10,000 and left what came after
/// unread, with nothing said; the walk is bounded by the member limit instead.
#[test]
fn a_block_after_many_empty_ones_is_still_read() {
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;
    let sig: [u8; 16] = [
        0xEF, 0xBE, 0xAD, 0xDE, b'N', b'u', b'l', b'l', b's', b'o', b'f', b't', b'I', b'n', b's',
        b't',
    ];
    let payload = b"MALWARETEST hidden behind twelve thousand empty blocks";
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::best());
    enc.write_all(payload).unwrap();
    let deflate = enc.finish().unwrap();
    let empties = 12_000usize;

    let mut blob = Vec::new();
    blob.extend_from_slice(b"MZ");
    blob.extend_from_slice(&[0u8; 62]);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&sig);
    blob.extend_from_slice(&0u32.to_le_bytes());
    blob.extend_from_slice(&((0x1c + empties * 4 + 4 + deflate.len() + 4) as u32).to_le_bytes());
    blob.extend(std::iter::repeat_n(0u8, empties * 4));
    blob.extend_from_slice(&((deflate.len() as u32) | 0x8000_0000).to_le_bytes());
    blob.extend_from_slice(&deflate);
    blob.extend_from_slice(&0u32.to_le_bytes());

    assert_eq!(detect(&blob), Some(Format::Nsis));
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Nsis, &blob, &mut budget).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.data.windows(11).any(|w| w == b"MALWARETEST")),
        "the block behind the empty ones was not read"
    );
}
