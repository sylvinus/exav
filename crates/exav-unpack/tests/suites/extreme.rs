//! Header fields at their extremes.
//!
//! A container's own numbers (offsets, counts, sizes) are the attacker's. A
//! sum or product of them that is not checked panics in builds with overflow
//! checks, which `walk` turns into a "decoder panicked" error, and wraps in the
//! WebAssembly builds, where it can defeat the bounds check next to it. Each
//! test here takes a valid container, sets one field at a time to a value near
//! the top of its range, and requires that no run ends in a panic or fails to
//! end at all.

use super::extract_each;
use exav_unpack::{Budget, Entry, Format, Limits};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const U64S: [u64; 7] = [
    u64::MAX,
    u64::MAX - 15,
    1 << 63,
    1 << 62,
    1 << 55,
    i64::MAX as u64,
    (1 << 44) - 1,
];
const U32S: [u32; 3] = [u32::MAX, 1 << 31, i32::MAX as u32];
/// How far past a field a sum with its position is made to wrap: the field
/// itself, and the offsets the formats read the next thing at.
const POSITION_OFFSETS: [usize; 4] = [0, 4, 8, 16];

/// What makes a changed input pass its own checks again.
type Fixup = dyn Fn(&mut [u8]) + Sync;

/// How long a walk of one of these small inputs may take. A real one is
/// milliseconds; one that wraps a position and loops is not stopped by the
/// budgets, which count bytes and members, not steps.
const HANG_AFTER: std::time::Duration = std::time::Duration::from_secs(10);

/// How the walk of `blob` went wrong: a panic inside the decoder, or no end
/// within [`HANG_AFTER`]. `None` when it ended, however it ended.
/// The bytes are let go before it returns, unless the walk did not end.
fn broke(fmt: Format, blob: &Arc<Vec<u8>>) -> Option<&'static str> {
    let blob = Arc::clone(blob);
    bounded(HANG_AFTER, move || {
        let mut limits = Limits::default();
        limits.max_buffer_bytes = 8 * 1024 * 1024;
        limits.max_extracted_bytes = 16 * 1024 * 1024;
        let mut budget = Budget::new(limits);
        let panicked = matches!(
            extract_each(fmt, &blob, &mut budget, &mut |_: Entry, _: &mut Budget| {
                None::<()>
            }),
            Err(e) if e.reason.contains("panicked")
        );
        drop(blob);
        panicked
    })
}

/// Runs `walk`, which says whether the decoder panicked: `Some("panic")` if it
/// did, `Some("hang")` if it did not end within `limit`, `None` otherwise.
///
/// A thread cannot be stopped: a walk that never ends is left running, and the
/// test reports it. The WebAssembly build has no threads, and can only say
/// after the fact that a walk took too long.
fn bounded(
    limit: std::time::Duration,
    walk: impl FnOnce() -> bool + Send + 'static,
) -> Option<&'static str> {
    #[cfg(not(target_family = "wasm"))]
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(walk());
        });
        match rx.recv_timeout(limit) {
            Ok(true) => Some("panic"),
            Ok(false) => None,
            Err(_) => Some("hang"),
        }
    }
    #[cfg(target_family = "wasm")]
    {
        let start = std::time::Instant::now();
        if walk() {
            Some("panic")
        } else if start.elapsed() > limit {
            Some("hang")
        } else {
            None
        }
    }
}

/// The sweeps are only worth their name if a walk that never ends is seen as
/// one, and a panic is not taken for it.
#[test]
fn a_walk_that_does_not_end_is_a_hang_and_a_panic_is_a_panic() {
    // A walk that ends at once is waited for a second; one that takes five
    // is a hang.
    let short = std::time::Duration::from_secs(1);
    assert_eq!(bounded(short, || false), None);
    assert_eq!(bounded(short, || true), Some("panic"));
    assert_eq!(
        bounded(short, || {
            std::thread::sleep(std::time::Duration::from_secs(5));
            false
        }),
        Some("hang")
    );
}

/// Sets every aligned 4- and 8-byte field, and every byte, inside `regions` to
/// the values above, one at a time, and returns the changes that panicked the
/// decoder or kept it from ending as `"offset width value (how)"`.
pub fn sweep(fmt: Format, blob: &[u8], regions: &[Range<usize>]) -> Vec<String> {
    sweep_fixing(fmt, blob, regions, None)
}

/// [`sweep`] for a format that checks a CRC over its headers: `fix` is run on
/// the input after each change and makes the checks pass again, or the walk
/// ends at the first header changed and reaches nothing after it.
///
/// Besides the fixed values, each field is set to what makes a sum with its own
/// position wrap, `2^32` or `2^64` minus the position and a few small offsets
/// from it: a bound check `position + length` is passed by a length near the
/// top of the range only for the one place the field sits.
pub fn sweep_fixing(
    fmt: Format,
    blob: &[u8],
    regions: &[Range<usize>],
    fix: Option<&Fixup>,
) -> Vec<String> {
    assert_eq!(
        broke(fmt, &Arc::new(blob.to_vec())),
        None,
        "the unmodified input already breaks"
    );
    let mut changes = Vec::new();
    let mut seen = std::collections::HashSet::new();
    // A value whose bytes read the same both ways, or are there already, is one
    // run less.
    let mut set = |at: usize, bytes: &[u8], what: String| {
        if blob[at..at + bytes.len()] != *bytes && seen.insert((at, bytes.to_vec())) {
            changes.push((at, bytes.to_vec(), what));
        }
    };
    for r in regions {
        let end = r.end.min(blob.len());
        for at in (r.start..end).step_by(4) {
            if at + 4 <= end {
                for v in U32S {
                    for bytes in [v.to_le_bytes(), v.to_be_bytes()] {
                        set(at, &bytes, format!("{at:#x} u32 {v:#x}"));
                    }
                }
                for d in POSITION_OFFSETS {
                    let v = 0u32.wrapping_sub((at + d) as u32);
                    for bytes in [v.to_le_bytes(), v.to_be_bytes()] {
                        set(at, &bytes, format!("{at:#x} u32 -{:#x}", at + d));
                    }
                }
            }
            // Every 4 bytes, not 8: a record inside a resource need not sit on
            // an 8-byte boundary of the file.
            if at + 8 <= end {
                for v in U64S {
                    for bytes in [v.to_le_bytes(), v.to_be_bytes()] {
                        set(at, &bytes, format!("{at:#x} u64 {v:#x}"));
                    }
                }
                for d in POSITION_OFFSETS {
                    let v = 0u64.wrapping_sub((at + d) as u64);
                    for bytes in [v.to_le_bytes(), v.to_be_bytes()] {
                        set(at, &bytes, format!("{at:#x} u64 -{:#x}", at + d));
                    }
                }
            }
        }
        for at in r.start..end.min(r.start + 1024) {
            for v in [0x80u8, 0xFF] {
                set(at, &[v], format!("{at:#x} u8 {v:#x}"));
            }
        }
    }

    // The changes are shared between threads: a sweep is thousands of walks.
    let next = AtomicUsize::new(0);
    let bad = Mutex::new(Vec::new());
    let work = || {
        // Changed in place and put back: some of these are images of megabytes.
        let mut trial = Arc::new(blob.to_vec());
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some((at, bytes, what)) = changes.get(i) else {
                break;
            };
            let field = *at..at + bytes.len();
            let to = Arc::make_mut(&mut trial);
            to[field.clone()].copy_from_slice(bytes);
            if let Some(fix) = fix {
                fix(to);
            }
            if let Some(how) = broke(fmt, &trial) {
                bad.lock().unwrap().push((i, format!("{what} ({how})")));
            }
            let to = Arc::make_mut(&mut trial);
            if fix.is_some() {
                to.copy_from_slice(blob);
            } else {
                to[field.clone()].copy_from_slice(&blob[field]);
            }
        }
    };
    #[cfg(target_family = "wasm")]
    work();
    #[cfg(not(target_family = "wasm"))]
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(1, |n| n.get()) {
            s.spawn(work);
        }
    });
    let mut bad = bad.into_inner().unwrap();
    bad.sort();
    bad.into_iter().map(|(_, what)| what).collect()
}

/// The first `len` bytes of up to `cap` evenly spread 512-byte sectors that are
/// not all zero: where a container keeps its headers and tables.
pub fn sectors(blob: &[u8], cap: usize, len: usize) -> Vec<Range<usize>> {
    let live: Vec<usize> = (0..blob.len() / 512)
        .map(|i| i * 512)
        .filter(|&s| blob[s..s + 512].iter().any(|&b| b != 0))
        .collect();
    if cap == 0 {
        return Vec::new();
    }
    let step = live.len().div_ceil(cap).max(1);
    live.into_iter().step_by(step).map(|s| s..s + len).collect()
}

#[cfg(feature = "diskimage")]
mod disk {
    use super::*;
    use crate::suites::diskimage::fixture;

    #[test]
    fn qcow2_fields_at_their_extremes() {
        let blob = fixture("compressed.qcow2");
        none(sweep(Format::Qcow2, &blob, &sectors(&blob, 24, 128)));
    }

    #[test]
    fn sparse_vmdk_fields_at_their_extremes() {
        let blob = fixture("sparse.vmdk");
        none(sweep(Format::Vmdk, &blob, &sectors(&blob, 24, 128)));
    }

    #[test]
    fn streamoptimized_vmdk_fields_at_their_extremes() {
        let blob = fixture("streamoptimized.vmdk");
        none(sweep(Format::Vmdk, &blob, &sectors(&blob, 24, 128)));
    }

    #[test]
    fn vhdx_fields_at_their_extremes() {
        let blob = fixture("dynamic.vhdx.gz");
        none(sweep(Format::Vhdx, &blob, &sectors(&blob, 24, 128)));
    }
}

#[cfg(feature = "vhd")]
#[test]
fn dynamic_vhd_fields_at_their_extremes() {
    use crate::suites::vhd::{dyn_header, footer};
    let block_size: u32 = 1024;
    let mut blob = footer(3, 512, block_size as u64 * 2);
    blob.extend_from_slice(&dyn_header(512 + 1024, 2, block_size));
    blob.extend_from_slice(&u32::MAX.to_be_bytes());
    blob.extend_from_slice(&5u32.to_be_bytes());
    blob.resize(5 * 512, 0);
    blob.extend_from_slice(&vec![0u8; 512 + block_size as usize]);
    blob.extend_from_slice(&footer(3, 512, block_size as u64 * 2));
    none(sweep(Format::Vhd, &blob, &[0..512, 512..1536, 1536..1600]));
}

#[cfg(feature = "ntfs")]
#[test]
fn ntfs_fields_at_their_extremes() {
    let blob = crate::suites::ntfs::fixture();
    // The boot sector, and every file record (1 KiB, "FILE") up to a few.
    let mut regions: Vec<Range<usize>> = Vec::new();
    regions.push(0..512);
    regions.extend(
        (0..blob.len().saturating_sub(4))
            .step_by(1024)
            .filter(|&at| &blob[at..at + 4] == b"FILE")
            .take(10)
            .map(|at| at..at + 512),
    );
    none(sweep(Format::Ntfs, &blob, &regions));
}

#[cfg(feature = "wim")]
#[test]
fn wim_fields_at_their_extremes() {
    let blob = crate::suites::wim::fixture("w_none.wim");
    // All of it: the directory entries are in the metadata resource, wherever
    // the writer put it.
    let whole = Range {
        start: 0,
        end: blob.len(),
    };
    none(sweep(Format::Wim, &blob, &[whole]));
}

/// One sample of each other container format, small, from the fixtures.
#[test]
fn other_containers_fields_at_their_extremes() {
    let samples: &[(Format, &str)] = &[
        (Format::Arc, "arc/sample.arc"),
        (Format::Arc, "arc/stored.arc"),
        (Format::Lz4, "lz4/one.lz4"),
        (Format::Lz4, "lz4/one_legacy.lz4"),
        (Format::Lz4, "lz4/one_sized.lz4"),
        (Format::Lz4, "lz4/two_frames.lz4"),
        (Format::Arj, "sample.arj"),
        (Format::Egg, "egg/directories.egg"),
        (Format::Egg, "egg/lzma_simple.egg"),
        (Format::Egg, "egg/globalencrypt.egg"),
        (Format::Upx, "upx_nrv2d.upx"),
        (Format::Upx, "upx_lzma.upx"),
        (Format::Ole, "ole/malformed_dir_order.ole"),
        (Format::Ole, "xlm_excel4_sample.xls"),
        (Format::Dmg, "dmg/hfs_plus_udzo.dmg"),
        (Format::Dmg, "dmg/encrypted.dmg"),
        (Format::Rar, "rar4/solid_x86.rar"),
        (Format::Rar, "rar4/two_windows.rar"),
        (Format::Rar, "rar5/hardlink.rar"),
        (Format::Rar, "rar_solid/solid_rar4.rar"),
        (Format::Zoo, "zoo/default.zoo"),
        (Format::Alz, "alz/defaults.alz"),
        (Format::Cab, "cab/mszip_lzx_qtm.cab"),
        (Format::Chm, "chm/benign-lzx.chm"),
        (Format::SevenZip, "7z/copy.7z"),
        (Format::SevenZip, "7z/aes_lzma2.7z"),
        (Format::Zip, "encrypted/zip_aes256_deflate.zip"),
        (Format::Xz, "xz/simple.xz"),
        (Format::Xz, "xz/multi.xz"),
        (Format::Lzip, "lzip_simple.lz"),
        (Format::Zip, "zip/dd_python_stored.zip"),
        (Format::Zip, "zip/eicar_deflate64.zip"),
        (Format::SevenZip, "7z/lzma2_solid.7z"),
        (Format::Binhex, "binhex/eicar.hqx.xor"),
        (Format::Lzw, "lzw/repetitive.b16.Z"),
        (Format::IshieldZ, "ishieldz/demo.z"),
        (Format::Hwp3, "hwp3/tika_testHWP_3.0.hwp"),
        (Format::Iso, "iso_short_record.iso"),
        (Format::Lha, "lha_delharc_overflow_min.lha"),
        (Format::Pdf, "pdf/empty_aesv2_r4.pdf"),
        (Format::Pdf, "pdf/empty_rc4_r3.pdf"),
        (Format::Pdf, "pdf/qpdf_actions_aes128.pdf"),
    ];
    let mut bad = Vec::new();
    for &(fmt, path) in samples {
        // To run one sample alone: EXTREME_ONLY=lz4/one.lz4
        if std::env::var("EXTREME_ONLY").is_ok_and(|only| !path.contains(&only)) {
            continue;
        }
        let p = format!("{}/tests/fixtures/{path}", env!("CARGO_MANIFEST_DIR"));
        let blob = exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
        if blob.len() > 200_000 {
            continue;
        }
        // A RAR is decoded with a large window on every run: its headers only.
        let (head, tail_len, nsectors) = if matches!(fmt, Format::Rar) {
            (160, 64, 0)
        } else {
            (1024, 512, 12)
        };
        let tail = blob.len().saturating_sub(tail_len);
        let mut regions = vec![
            Range {
                start: 0,
                end: blob.len().min(head),
            },
            Range {
                start: tail,
                end: blob.len(),
            },
        ];
        regions.extend(sectors(&blob, nsectors, 64));
        bad.extend(
            sweep(fmt, &blob, &regions)
                .into_iter()
                .map(|w| format!("{path} {w}")),
        );
    }
    none(bad);
}

/// The header ranges of an ARJ archive and where each one's CRC-32 sits: the
/// main header, then each member's, with their extended headers.
#[cfg(feature = "arj")]
fn arj_header_crcs(blob: &[u8]) -> Vec<(Range<usize>, usize)> {
    let u16_at = |at: usize| u16::from_le_bytes([blob[at], blob[at + 1]]) as usize;
    let u32_at = |at: usize| u32::from_le_bytes(blob[at..at + 4].try_into().unwrap()) as usize;
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 4 <= blob.len() && blob[pos..pos + 2] == [0x60, 0xEA] {
        let size = u16_at(pos + 2);
        if size == 0 || pos + 4 + size + 4 > blob.len() {
            break;
        }
        let header = pos + 4..pos + 4 + size;
        out.push((header.clone(), header.end));
        pos = header.end + 4;
        loop {
            let ext = u16_at(pos);
            pos += 2;
            if ext == 0 {
                break;
            }
            out.push((pos..pos + ext, pos + ext));
            pos += ext + 4;
        }
        // The first is the main header; a member's header says how much
        // packed data follows it.
        if out.len() > 1 && size >= 16 {
            pos += u32_at(header.start + 12);
        }
    }
    out
}

/// ARJ checks a CRC over each header, so a changed field ends the walk at the
/// first header unless the CRC is made right again.
#[cfg(feature = "arj")]
#[test]
fn arj_fields_with_their_crc_made_right_at_their_extremes() {
    let p = format!("{}/tests/fixtures/sample.arj", env!("CARGO_MANIFEST_DIR"));
    let blob = exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    let crcs = arj_header_crcs(&blob);
    assert!(crcs.len() >= 2, "a main header and a member's: {crcs:?}");
    let fix = move |work: &mut [u8]| {
        for (range, at) in &crcs {
            if at + 4 <= work.len() {
                let crc = crc32fast::hash(&work[range.clone()]);
                work[*at..*at + 4].copy_from_slice(&crc.to_le_bytes());
            }
        }
    };
    let whole = Range {
        start: 0,
        end: blob.len(),
    };
    none(sweep_fixing(Format::Arj, &blob, &[whole], Some(&fix)));
}

/// A skippable frame ahead of a real one, whose size field is the skip: on a
/// 32-bit `usize` the position after a large skip saturates, and the next
/// bound check adds to it.
#[test]
fn lz4_with_a_skippable_frame_fields_at_their_extremes() {
    let p = format!("{}/tests/fixtures/lz4/one.lz4", env!("CARGO_MANIFEST_DIR"));
    let frame = exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    let mut blob = Vec::new();
    blob.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    blob.extend_from_slice(&4u32.to_le_bytes());
    blob.extend_from_slice(&[0; 4]);
    blob.extend_from_slice(&frame);
    none(sweep(Format::Lz4, &blob, &[Range { start: 0, end: 24 }]));
}

/// Fails with the first few changes in `bad`.
pub fn none(bad: Vec<String>) {
    assert!(
        bad.is_empty(),
        "{} field values panic or hang the decoder, first: {:?}",
        bad.len(),
        &bad[..bad.len().min(12)]
    );
}
