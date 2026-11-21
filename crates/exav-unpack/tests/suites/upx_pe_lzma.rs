//! UPX 5.x executables packed with LZMA, 32 and 64-bit.
//!
//! `fixtures/upx_pe` holds a small program packed by UPX 5.3.1 (rebuilt by
//! `scripts/build-upx-pe-fixtures.sh`). A PE carries a bare `PackHeader`, and
//! only the NRV methods were read from one: a 32-bit LZMA image was not taken
//! as UPX and went to the stub emulator, a 64-bit one ended unread.
//!
//! The decoder's output is checked three ways: the original's bytes in the
//! unpacked code (no filter, no relocations), the unpacked image of the same
//! program packed with NRV2B (a second decoder), and the strings of the data.

use exav_unpack::{Budget, Format, Limits, extract};

/// Name, then the program packed with LZMA, with NRV2B, and with LZMA and no
/// filter.
type Shape = (&'static str, &'static [u8], &'static [u8], &'static [u8]);

const SHAPES: [Shape; 2] = [
    (
        "32-bit",
        include_bytes!("../fixtures/upx_pe/lzma_32.exe"),
        include_bytes!("../fixtures/upx_pe/nrv2b_32.exe"),
        include_bytes!("../fixtures/upx_pe/lzma_nofilter_32.exe"),
    ),
    (
        "64-bit",
        include_bytes!("../fixtures/upx_pe/lzma_64.exe"),
        include_bytes!("../fixtures/upx_pe/nrv2b_64.exe"),
        include_bytes!("../fixtures/upx_pe/lzma_nofilter_64.exe"),
    ),
];

/// The one member of a UPX image that unpacked in full.
fn unpacked(packed: &[u8]) -> Vec<u8> {
    let mut budget = Budget::new(Limits::default());
    let entries = extract(Format::Upx, &packed, &mut budget).expect("extract");
    let image = entries
        .iter()
        .find(|e| e.name == "upx-rebuilt-pe")
        .unwrap_or_else(|| {
            panic!(
                "no unpacked image: {:?}",
                entries
                    .iter()
                    .map(|e| (&e.name, e.unsupported))
                    .collect::<Vec<_>>()
            )
        });
    assert!(image.unsupported.is_none(), "{:?}", image.unsupported);
    image.data.clone()
}

/// A 32-bit image was read by the stub emulator instead, a 64-bit one by
/// nothing: both must be UPX and be read by the UPX reader.
#[test]
fn lzma_images_are_taken_as_upx() {
    for (shape, lzma, nrv2b, nofilter) in SHAPES {
        for packed in [lzma, nrv2b, nofilter] {
            assert!(exav_unpack::is_upx(packed), "{shape}");
        }
    }
}

#[test]
fn lzma_and_nrv2b_give_the_same_image() {
    for (shape, lzma, nrv2b, _) in SHAPES {
        let (a, b) = (unpacked(lzma), unpacked(nrv2b));
        assert!(!a.is_empty(), "{shape}");
        assert!(a == b, "{shape}: the LZMA image differs from the NRV2B one");
        for marker in [
            &b"EXAV-UPX-PE-MARKER-DATA-0123456789"[..],
            b"EXAV-UPX-PE-MARKER-TEXT hello from the fixture",
            b"The quick brown fox jumps over the lazy dog while the packer looks on.",
        ] {
            assert!(
                a.windows(marker.len()).any(|w| w == marker),
                "{shape}: {}",
                String::from_utf8_lossy(marker)
            );
        }
    }
}

/// Without the filter or relocations to undo, the image is the program.
#[cfg(feature = "pepack")]
#[test]
fn lzma_code_is_the_originals() {
    use super::pe_fidelity::{Verdict, compare};
    let originals: [&[u8]; 2] = [
        include_bytes!("../fixtures/upx_pe/fixed32.exe"),
        include_bytes!("../fixtures/upx_pe/fixed64.exe"),
    ];
    for ((shape, _, _, nofilter), original) in SHAPES.into_iter().zip(originals) {
        let dump = unpacked(nofilter);
        let fidelity = compare(original, &dump).expect(shape);
        assert!(fidelity.compared >= 256, "{shape}: {}", fidelity.compared);
        assert_eq!(
            fidelity.verdict,
            Verdict::Match,
            "{shape}: {} bytes differ, first runs {:?}",
            fidelity.differing,
            fidelity.runs
        );
        assert!(fidelity.entry_same, "{shape}");
    }
}

/// An LZMA stream that ends before the size the header gives is not handed
/// over as an image, and the file is not left unreported.
#[test]
fn a_cut_lzma_image_is_reported() {
    for (shape, lzma, _, _) in SHAPES {
        let mut cut = lzma.to_vec();
        let header = cut.windows(4).position(|w| w == b"UPX!").expect(shape);
        cut[header + 20..header + 24].copy_from_slice(&300u32.to_le_bytes());
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Upx, &cut, &mut budget).expect("extract");
        assert!(
            entries.iter().all(|e| e.name != "upx-rebuilt-pe"),
            "{shape}: a cut stream was handed over as an image"
        );
        // The stub still holds the stream, so the emulator may recover the
        // image where the header could not (the 32-bit one).
        assert!(
            entries
                .iter()
                .any(|e| e.unsupported.is_some() || e.name == "UPX-emulated"),
            "{shape}: the unread image was not reported"
        );
    }
}

/// What follows the image does not change what it unpacks to. A bare
/// `PackHeader` read as an `l_info` fits once the file is long enough for its
/// `u_file_size` to pass as the size of a block, and that reading was final:
/// a 64-bit image with an overlay past that size was left unread.
#[test]
fn an_overlay_does_not_change_the_unpacked_image() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut noise = |n: usize| -> Vec<u8> {
        (0..n)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                (seed >> 24) as u8
            })
            .collect()
    };
    for (shape, lzma, nrv2b, nofilter) in SHAPES {
        for packed in [lzma, nrv2b, nofilter] {
            let alone = unpacked(packed);
            for size in [4 << 10, 8 << 10, 16 << 10, 256 << 10] {
                for overlay in [vec![0u8; size], noise(size)] {
                    let mut file = packed.to_vec();
                    file.extend_from_slice(&overlay);
                    assert!(exav_unpack::is_upx(&file), "{shape} +{size}");
                    assert!(
                        unpacked(&file) == alone,
                        "{shape} +{size}: the image differs from the one without an overlay"
                    );
                }
            }
        }
    }
}

/// The PackHeader's `u_file_size` is not read by the stub, so a file can set it
/// to make the same bytes pass as a block of an `l_info` chain: with `c_len`
/// the block is stored, and the chain "decodes" to the compressed stream. That
/// must not stand in for the image.
#[test]
fn a_u_file_size_that_makes_a_chain_does_not_hide_the_image() {
    for (shape, lzma, nrv2b, nofilter) in SHAPES {
        for packed in [lzma, nrv2b, nofilter] {
            let alone = unpacked(packed);
            let header = packed.windows(4).position(|w| w == b"UPX!").expect(shape);
            let c_len = u32::from_le_bytes(packed[header + 20..header + 24].try_into().unwrap());
            for size in [c_len, c_len - 1, 1] {
                for overlay in [0, 64 << 10] {
                    let mut file = packed.to_vec();
                    file[header + 24..header + 28].copy_from_slice(&size.to_le_bytes());
                    file.resize(file.len() + overlay, 0);
                    assert!(
                        unpacked(&file) == alone,
                        "{shape} u_file_size {size} +{overlay}: not the image"
                    );
                }
            }
        }
    }
}
