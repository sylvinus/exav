//! cramfs: reading the filesystem, a block at a time.
//!
//! The images are what `mkcramfs` writes for the tree of `tree.py` and a file of
//! three blocks of zeros and a tail (`fixtures/fs/make.sh`): plain, padded by 512
//! bytes for boot code, with the empty blocks made holes, with extended block
//! pointers, and byte-swapped, as an image of a big-endian machine is.

use super::fs_tree::{assert_streams_alike, assert_tree, came, image, members, tree, walked};
use exav_unpack::{Format, Limits, detect};

const IMAGES: [&str; 5] = [
    "cramfs",
    "cramfs_padded",
    "cramfs_holes",
    "cramfs_extended",
    "cramfs_big_endian",
];

fn want() -> Vec<(String, Vec<u8>)> {
    let mut want = tree(false);
    let mut zeros = vec![0u8; 12288];
    zeros.extend_from_slice(b"end");
    want.push(("zeros.bin".to_string(), zeros));
    want
}

#[test]
fn a_cramfs_image_is_recognised() {
    for name in IMAGES {
        assert_eq!(detect(&image(name)), Some(Format::Cramfs), "{name}");
    }
}

#[test]
fn every_kind_of_image_reads_the_same_tree() {
    for name in IMAGES {
        let e = members(Format::Cramfs, &image(name));
        std::panic::catch_unwind(|| assert_tree(&e, &want())).unwrap_or_else(|_| panic!("{name}"));
    }
}

#[test]
fn files_over_the_buffer_limit_are_read_as_they_go() {
    for name in IMAGES {
        assert_streams_alike(Format::Cramfs, &image(name), 1000);
    }
}

#[test]
fn an_image_cut_short_is_reported() {
    let img = image("cramfs");
    let (e, end) = walked(Format::Cramfs, &img[..100], Limits::default());
    assert!(e.is_empty() && end.is_err());
    let (e, end) = walked(Format::Cramfs, &img[..img.len() / 2], Limits::default());
    assert!(end.is_err() || e.iter().any(|x| x.unsupported.is_some()));
}

/// A root of no size in an image that has files is one that cannot be read.
#[test]
fn a_root_directory_of_no_size_is_reported() {
    let mut img = image("cramfs");
    // The root inode is at 64, its 24-bit size at its byte 4; then its place
    // too, so that it looks empty.
    for also_offset in [false, true] {
        img[68..71].fill(0);
        if also_offset {
            let word = u32::from_le_bytes(img[72..76].try_into().unwrap()) & 0x3F;
            img[72..76].copy_from_slice(&word.to_le_bytes());
        }
        let (e, end) = walked(Format::Cramfs, &img, Limits::default());
        assert!(e.is_empty() && end.is_err(), "{also_offset}: {e:?}");
    }
}

/// A block that does not inflate is a file reported with what came before it.
#[test]
fn a_block_that_does_not_inflate_is_a_file_reported_with_what_precedes_it() {
    let mut img = image("cramfs");
    let at = img.len() - 3000;
    for b in &mut img[at..at + 1000] {
        *b ^= 0x5A;
    }
    let (e, _) = walked(Format::Cramfs, &img, Limits::default());
    assert!(
        e.iter().any(|x| x.unsupported.is_some()),
        "nothing was reported"
    );
    assert!(
        e.iter().any(|x| x.unsupported.is_none()),
        "nothing else was read"
    );
}

/// A file that breaks part way says why, held or read as it goes, and gives the
/// blocks before the break. Each image has one byte changed (the offsets were
/// found by changing each byte in turn), or is cut.
#[test]
fn a_file_that_breaks_part_way_says_why() {
    let flipped = |name: &str, at: usize, x: u8| {
        let mut d = image(name);
        d[at] ^= x;
        d
    };
    let cases = [
        (flipped("cramfs", 98, 0xFF), "big4k.bin", "go backwards"),
        (
            flipped("cramfs", 100, 0xFF),
            "big4k.bin",
            "longer than a page",
        ),
        (flipped("cramfs", 96, 0xFF), "big4k.bin", "did not inflate"),
        (
            flipped("cramfs_extended", 100, 0x80),
            "big4k.bin",
            "direct pointer",
        ),
        (
            image("cramfs")[..7698].to_vec(),
            "a/b/c/deep.bin",
            "not all in the volume",
        ),
    ];
    for (damaged, name, why) in cases {
        let h = members(Format::Cramfs, &image("cramfs"))
            .into_iter()
            .find(|m| m.name == name)
            .unwrap();
        // Held, then read as it goes (a buffer limit under the file's size).
        for cap in [1 << 30, 1000] {
            let (got, _) = came(Format::Cramfs, &damaged, cap);
            let c = got.iter().find(|c| c.name == name).expect(name);
            let said = c.unsupported.map(String::from).or(c.read_error.clone());
            assert!(
                said.as_ref().is_some_and(|s| s.contains(why)),
                "{name}, buffer limit {cap}: {said:?}"
            );
            assert!(c.data.len() < h.data.len(), "{name}, buffer limit {cap}");
            assert_eq!(c.streamed, cap == 1000, "{name}");
        }
    }
}
