//! SquashFS: reading the filesystem, a block at a time.
//!
//! The images are what `mksquashfs` writes for the tree of `tree.py`, in each
//! of its compressions, with blocks of 4 KiB, and with nothing compressed
//! (`fixtures/fs/make.sh`). The tree has a file of 70 MiB that is holes but for
//! three places in it, and a link, which holds no file.

use super::fs_tree::{assert_streams_alike, assert_tree, image, members, tree, walked};
use exav_unpack::{Format, Limits, detect};

const IMAGES: [&str; 8] = [
    "squashfs_gzip",
    "squashfs_xz",
    "squashfs_lzo",
    "squashfs_lz4",
    "squashfs_zstd",
    "squashfs_lzma",
    "squashfs_small_blocks",
    "squashfs_uncompressed",
];

#[test]
fn a_squashfs_image_is_recognised() {
    for name in IMAGES {
        assert_eq!(detect(&image(name)), Some(Format::Squashfs), "{name}");
    }
}

/// The image behind an ELF program is found where the program's section table
/// ends, whatever size a segment gives itself.
#[test]
fn the_image_of_an_appimage_is_found_whatever_its_segments_say() {
    let img = image("squashfs_gzip");
    for size in [120u64, 1 << 40] {
        let mut file = vec![0u8; 256];
        for (at, bytes) in [
            (0, &b"\x7fELF\x02\x01\x01"[..]),
            (32, &64u64.to_le_bytes()),
            (40, &192u64.to_le_bytes()),
            (54, &56u16.to_le_bytes()),
            (56, &1u16.to_le_bytes()),
            (58, &64u16.to_le_bytes()),
            (60, &1u16.to_le_bytes()),
            (96, &size.to_le_bytes()),
        ] {
            file[at..at + bytes.len()].copy_from_slice(bytes);
        }
        file.extend_from_slice(&img);
        assert_eq!(detect(&file), Some(Format::Sfx), "{size}");
    }
}

/// The same tree comes out of an image in every compression, in blocks of 128
/// KiB and of 4 KiB, with tails in fragments and without compression, with the
/// holes of the sparse file read as zeros.
#[test]
fn every_compression_reads_the_same_tree() {
    for name in IMAGES {
        let e = members(Format::Squashfs, &image(name));
        std::panic::catch_unwind(|| assert_tree(&e, &tree(true)))
            .unwrap_or_else(|_| panic!("{name}"));
    }
}

/// A file over the buffer limit is read as it goes, whatever compresses its
/// blocks.
#[test]
fn files_over_the_buffer_limit_are_read_as_they_go() {
    for name in IMAGES {
        assert_streams_alike(Format::Squashfs, &image(name), 8192);
    }
}

/// `img`, an image with LZMA blocks, with the dictionary each block's header
/// declares changed to `dict`. The blocks of the image declare 8 KiB and 128
/// KiB and begin with the properties byte 0x5d, a dictionary size and the size
/// of the block, which is not over a megabyte.
fn with_declared_dictionary(mut img: Vec<u8>, dict: u32) -> (Vec<u8>, usize) {
    let mut changed = 0;
    for at in 0..img.len().saturating_sub(13) {
        let declared = u32::from_le_bytes(img[at + 1..at + 5].try_into().unwrap());
        let size = u64::from_le_bytes(img[at + 5..at + 13].try_into().unwrap());
        if img[at] == 0x5d && [8192, 131_072].contains(&declared) && size <= 1 << 20 {
            img[at + 1..at + 5].copy_from_slice(&dict.to_le_bytes());
            changed += 1;
        }
    }
    (img, changed)
}

/// A block that declares a dictionary of 128 MiB or more and makes a few KiB is
/// read: the dictionary is the window `lzma_window` gives, which is no more
/// than the block makes. (Blocks that declared 128 MiB or more were refused.)
#[test]
fn an_lzma_block_that_declares_a_large_dictionary_and_makes_little_is_read() {
    let want = members(Format::Squashfs, &image("squashfs_lzma"));
    assert_tree(&want, &tree(true));
    for dict in [128 << 20, 192 << 20, 1 << 30] {
        let (img, changed) = with_declared_dictionary(image("squashfs_lzma"), dict);
        assert!(changed >= 6, "{changed} block headers found");
        let e = members(Format::Squashfs, &img);
        std::panic::catch_unwind(|| assert_tree(&e, &tree(true)))
            .unwrap_or_else(|_| panic!("a dictionary of {dict} bytes"));
    }
}

/// An image cut short is a filesystem whose tables are not all there; the files
/// before the cut are partial or reported.
#[test]
fn an_image_cut_short_is_reported() {
    let img = image("squashfs_gzip");
    let (e, end) = walked(Format::Squashfs, &img[..200], Limits::default());
    assert!(e.is_empty() && end.is_err());
    let (e, end) = walked(Format::Squashfs, &img[..img.len() / 2], Limits::default());
    assert!(end.is_err() || e.iter().any(|x| x.unsupported.is_some()));
}

/// A block that does not decompress is a file reported with what came before.
#[test]
fn a_block_that_does_not_decompress_is_a_file_reported_with_what_precedes_it() {
    let mut img = image("squashfs_small_blocks");
    // The data blocks begin after the 96 bytes of the superblock; spoil the
    // middle of the data, which is a few blocks of a few files.
    for b in &mut img[2000..3000] {
        *b ^= 0xA5;
    }
    let (e, end) = walked(Format::Squashfs, &img, Limits::default());
    let _ = end;
    assert!(
        e.iter().any(|x| x.unsupported.is_some()),
        "nothing was reported"
    );
    assert!(
        e.iter().any(|x| x.unsupported.is_none()),
        "nothing else was read"
    );
}
