//! UPX on Linux AArch64: the blocks of the program are in two chains with the
//! loader between them, and the branches of the code are filtered.
//!
//! `fixtures/upx_arm64` holds a small program packed by UPX 5.3.1 (rebuilt by
//! `scripts/build-upx-arm64-fixtures.sh`). Only the first chain was read, which
//! left most of the program out: the segment contents, not the bytes between
//! them.

use exav_unpack::{Budget, Format, Limits, extract};

const ORIGINAL: &[u8] = include_bytes!("../fixtures/upx_arm64/mini.elf");

fn unpacked(packed: &[u8]) -> Vec<u8> {
    let entries = extract(Format::Upx, &packed, &mut Budget::new(Limits::default())).unwrap();
    let image = entries
        .iter()
        .find(|e| e.name == "upx-decompressed")
        .expect("no unpacked image");
    assert!(image.unsupported.is_none(), "{:?}", image.unsupported);
    image.data.clone()
}

/// The unpacked file is the program, byte for byte: its length (the bytes of
/// the second chain), its layout (the segments where the headers put them) and
/// its code (the branches back as they were).
#[test]
fn the_unpacked_file_is_the_original() {
    for packed in [
        &include_bytes!("../fixtures/upx_arm64/lzma.upx")[..],
        include_bytes!("../fixtures/upx_arm64/nrv2b.upx"),
    ] {
        let image = unpacked(packed);
        assert_eq!(image.len(), ORIGINAL.len());
        assert!(
            image == ORIGINAL,
            "the unpacked file differs from the original"
        );
    }
}

/// The packed file with `count` stored blocks of 4 bytes, one after the other,
/// put between its two chains: each of their bytes may start a plausible block.
fn with_plausible_blocks(count: usize) -> Vec<u8> {
    let packed = include_bytes!("../fixtures/upx_arm64/lzma.upx");
    let word = |at: usize| u32::from_le_bytes(packed[at..at + 4].try_into().unwrap()) as usize;
    // The end of the first chain: the first `b_info` that is none.
    let magic = packed.windows(4).position(|w| w == b"UPX!").unwrap();
    let mut end = magic - 4 + 24;
    while word(end) != 0 && word(end + 4) != 0 && word(end + 4) <= word(end) {
        end += 12 + word(end + 4);
    }
    let mut crafted = packed[..end + 12].to_vec();
    for _ in 0..count {
        crafted.extend_from_slice(&[4, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0xAA, 0xAA, 0xAA, 0xAA]);
    }
    crafted.extend_from_slice(&packed[end + 12..]);
    crafted
}

/// The second chain is still found among some plausible blocks.
#[test]
fn the_second_chain_is_found_among_plausible_blocks() {
    assert!(unpacked(&with_plausible_blocks(1000)) == ORIGINAL);
}

/// The search for the second chain does work proportional to the file's
/// size, whatever the bytes are: 16 MB of plausible blocks are probed a few
/// times each at most, and what is not found is reported, not left out
/// silently.
#[test]
fn many_plausible_block_starts_cost_linear_work() {
    let crafted = with_plausible_blocks(1_000_000);
    exav_unpack::work::reset();
    let entries = extract(Format::Upx, &crafted, &mut Budget::new(Limits::default())).unwrap();
    // Each offset once, and the search's own budget of four a byte at most.
    let probed = exav_unpack::work::count(exav_unpack::work::Work::BlockProbes);
    assert!(probed > 0, "the count reaches the blocks");
    assert!(
        probed <= 5 * crafted.len() as u64,
        "{probed} offsets probed"
    );
    let image = entries
        .iter()
        .find(|e| e.name == "upx-decompressed")
        .expect("no unpacked image");
    assert!(
        image.data == ORIGINAL || image.unsupported.is_some(),
        "{} bytes read, nothing reported",
        image.data.len()
    );
}

/// What a file past `--max-object-bytes` gives of a second chain that is far
/// from the first: found when the bytes up to it can be held, and a limit
/// when they cannot, not a chain that is not there.
#[test]
fn a_second_chain_past_what_can_be_held_is_a_limit() {
    use exav_unpack::source::BlockCache;
    use std::io::Cursor;
    // The two chains are 128 KiB apart.
    let crafted = with_plausible_blocks(8192);
    let read = |limit: u64| {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = limit;
        let cache = BlockCache::with_sizes(Cursor::new(crafted.clone()), 4096, 16 * 4096).unwrap();
        extract(Format::Upx, &cache, &mut Budget::new(limits))
    };
    let entries = read(1 << 20).expect("held up to the second chain");
    let image = entries
        .iter()
        .find(|e| e.name == "upx-decompressed")
        .unwrap();
    assert!(image.data == ORIGINAL);
    let Err(hit) = read(64 * 1024) else {
        panic!("the second chain is past the part held");
    };
    assert!(!hit.is_corrupt(), "{hit:?}");
    assert!(hit.reason.contains("--max-object-bytes"), "{}", hit.reason);
}

/// A file whose second chain is cut is not read as whole.
#[test]
fn a_cut_second_chain_is_reported() {
    let packed = include_bytes!("../fixtures/upx_arm64/lzma.upx");
    let cut = &packed[..packed.len() - 400];
    let entries = extract(Format::Upx, &cut, &mut Budget::new(Limits::default())).unwrap();
    assert!(
        entries.iter().any(|e| e.unsupported.is_some()),
        "{:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.unsupported))
            .collect::<Vec<_>>()
    );
}
