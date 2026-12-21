//! `--alert-exceeds-max`: report a budget stop as a ClamAV-named detection.
//!
//! exav and ClamAV model the same condition in two vocabularies. exav says
//! "this scan did not finish" with a `LIMITS-EXCEEDED` verdict. That is honest, but it
//! needs the clamd `ERROR` reply shape, which most clients read as *the scanner
//! broke* rather than *this file is interesting*. ClamAV says
//! `Heuristics.Limits.Exceeded.MaxFiles FOUND`, an ordinary detection that fits
//! the protocol's three reply shapes and that gateways already have policy for.
//!
//! This flag is the bridge: same facts, ClamAV's names, opt-in.
//!
//! The alert name comes from a **typed** `LimitKind` carried on the
//! `LimitHit`, never from parsing the human-readable reason. Deriving a
//! detection name from prose is how a reworded message silently becomes a
//! different alert.

use exav_core::{ScanOptions, Scanner, Verdict, analyze, loader};
use exav_unpack::zip_write::{FileOptions, ZipWriter};
use std::io::Write;

fn scanner() -> Scanner {
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", b"Zzz.Never:0:*:deadbeefdeadbeefdead\n", true);
    l.build().expect("build database")
}

/// A ZIP holding more members than the file-count budget allows.
fn zip_with_members(n: usize) -> Vec<u8> {
    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for i in 0..n {
        z.start_file(&format!("m{i}.txt"), FileOptions::default())
            .unwrap();
        z.write_all(b"padding padding padding\n").unwrap();
    }
    z.finish().unwrap().into_inner()
}

/// Budget tightened so the fixture is guaranteed to trip it.
fn tight(alert: bool) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.alert_exceeds_max = alert;
    o.limits.max_members = 4;
    o
}

#[test]
fn a_budget_stop_is_a_limits_verdict_by_default() {
    let db = scanner();
    let blob = zip_with_members(40);
    match analyze(&db, &blob, &tight(false)).verdict {
        Verdict::LimitsExceeded { .. } => {}
        other => panic!("expected the default LIMITS-EXCEEDED verdict, got {other:?}"),
    }
}

#[test]
fn alert_exceeds_max_turns_it_into_a_clamav_named_detection() {
    let db = scanner();
    let blob = zip_with_members(40);
    match analyze(&db, &blob, &tight(true)).verdict {
        Verdict::Infected { signature, .. } => {
            assert!(
                signature.starts_with("Heuristics.Limits.Exceeded."),
                "must use ClamAV's alert family; got {signature}"
            );
            // The kind must be the one that actually stopped the scan. A generic
            // name would be worse than useless: an operator tuning limits needs
            // to know *which* budget to raise.
            assert_eq!(
                signature, "Heuristics.Limits.Exceeded.MaxFiles",
                "the file-count budget stopped this scan, so the alert must say so"
            );
        }
        other => panic!("expected a Heuristics.Limits.Exceeded.* detection, got {other:?}"),
    }
}

/// Found by `fuzz/fuzz_targets/full_pipeline.rs` (a bz2 bomb under
/// `--alert-exceeds-max`): `--all-matches` dropped the alert a walk stopped by a
/// budget turned into, and reported the scan complete with nothing found. A
/// single-match scan names the budget; so must the list.
#[test]
fn all_matches_names_the_budget_that_stopped_the_walk() {
    let db = scanner();
    let blob = zip_with_members(40);
    let opts = tight(true);
    let Verdict::Infected { signature, .. } = analyze(&db, &blob, &opts).verdict else {
        panic!("a single-match scan should name the budget");
    };
    let (names, outcome) = exav_core::analyze_all_with_outcome(&db, &blob, &opts);
    let names: Vec<_> = names.into_iter().map(|(n, _)| n).collect();
    assert_eq!(names, [signature], "{outcome:?}");
}

#[test]
fn the_recursion_budget_reports_its_own_name() {
    let db = scanner();
    // Nested ZIPs deeper than the recursion budget.
    let mut blob = b"payload payload payload\n".to_vec();
    for i in 0..8 {
        let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        z.start_file(&format!("n{i}.zip"), FileOptions::default())
            .unwrap();
        z.write_all(&blob).unwrap();
        blob = z.finish().unwrap().into_inner();
    }
    let mut opts = ScanOptions::default();
    opts.alert_exceeds_max = true;
    opts.limits.max_recursion = 2;

    match analyze(&db, &blob, &opts).verdict {
        Verdict::Infected { signature, .. } => assert_eq!(
            signature, "Heuristics.Limits.Exceeded.MaxRecursion",
            "depth stopped this scan, not size or count"
        ),
        other => panic!("expected MaxRecursion, got {other:?}"),
    }
}

/// A PE shaped like a packed file (entry point in a writable section, a
/// destination section with no raw data) whose stub is `jmp $`.
#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
fn spinning_packed_pe() -> Vec<u8> {
    let (pe, opt_size, raw) = (0x80usize, 0xe0usize, 0x400usize);
    let mut d = vec![0u8; raw + 0x1000];
    d[..2].copy_from_slice(b"MZ");
    d[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
    d[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
    d[coff + 2..coff + 4].copy_from_slice(&2u16.to_le_bytes());
    d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    d[opt + 16..opt + 20].copy_from_slice(&0xe000u32.to_le_bytes());
    d[opt + 28..opt + 32].copy_from_slice(&0x40_0000u32.to_le_bytes());
    d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    d[opt + 56..opt + 60].copy_from_slice(&0x2_0000u32.to_le_bytes());
    d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    let s0 = opt + opt_size;
    d[s0..s0 + 5].copy_from_slice(b".text");
    d[s0 + 8..s0 + 12].copy_from_slice(&0xd000u32.to_le_bytes());
    d[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    d[s0 + 36..s0 + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
    let s1 = s0 + 40;
    d[s1..s1 + 5].copy_from_slice(b".data");
    d[s1 + 8..s1 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    d[s1 + 12..s1 + 16].copy_from_slice(&0xe000u32.to_le_bytes());
    d[s1 + 16..s1 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    d[s1 + 20..s1 + 24].copy_from_slice(&(raw as u32).to_le_bytes());
    d[s1 + 36..s1 + 40].copy_from_slice(&0xe000_0060u32.to_le_bytes());
    d[raw..raw + 2].copy_from_slice(&[0xeb, 0xfe]);
    d
}

#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
#[test]
fn the_emulation_budget_reports_its_own_name() {
    let db = scanner();
    let blob = spinning_packed_pe();
    let mut opts = ScanOptions::default();
    opts.limits.max_pe_emulation_steps = 10_000;
    match analyze(&db, &blob, &opts).verdict {
        Verdict::LimitsExceeded { reason } => assert!(
            reason.contains("--max-pe-emulation-steps"),
            "the reason names the flag to raise: {reason}"
        ),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    opts.alert_exceeds_max = true;
    match analyze(&db, &blob, &opts).verdict {
        Verdict::Infected { signature, .. } => {
            assert_eq!(signature, "Heuristics.Limits.Exceeded.MaxScanTime")
        }
        other => panic!("expected MaxScanTime, got {other:?}"),
    }
}

/// `spinning_packed_pe` with `name` on its first section, a packer's marker, so
/// the packer is identified and the stub still recovers nothing.
#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
pub(crate) fn marked_spinning_pe(name: &[u8]) -> Vec<u8> {
    let mut d = spinning_packed_pe();
    let first_section = 0x80 + 4 + 20 + 0xe0;
    d[first_section..first_section + 8].fill(0);
    d[first_section..first_section + name.len()].copy_from_slice(name);
    d
}

/// `spinning_packed_pe` with a UPX PackHeader (NRV2B, 64 KiB from 32 bytes of
/// zeros) that does not decode: the UPX reader runs the stub instead.
#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
fn upx_spinning_pe() -> Vec<u8> {
    let mut d = spinning_packed_pe();
    let at = 0x500;
    d[at..at + 4].copy_from_slice(b"UPX!");
    d[at + 6] = 2; // NRV2B
    d[at + 16..at + 20].copy_from_slice(&0x1_0000u32.to_le_bytes());
    d[at + 20..at + 24].copy_from_slice(&32u32.to_le_bytes());
    d
}

/// A stub a budget cuts before it recovers anything: the scan ends on that
/// limit (`flag` is named), unless `--detect packed` is on, which reports the
/// packer it identified. Through the PE packer reader (ASPack, and UPX with its
/// header stripped) and through the UPX reader (a header that does not decode),
/// which name UPX alike.
#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
fn assert_cut_stub_is_a_limit_or_its_packer(mut opts: ScanOptions, flag: &str) {
    let db = scanner();
    for (case, blob, packer) in [
        ("aspack sections", marked_spinning_pe(b".aspack"), "ASPack"),
        ("upx sections", marked_spinning_pe(b"UPX0"), "UPX"),
        ("upx header", upx_spinning_pe(), "UPX"),
    ] {
        opts.alert_packed = false;
        match analyze(&db, &blob, &opts).verdict {
            Verdict::LimitsExceeded { reason } => {
                assert!(reason.contains(flag), "{case}: {reason}")
            }
            other => panic!("{case}: expected LIMITS-EXCEEDED, got {other:?}"),
        }
        opts.alert_packed = true;
        match analyze(&db, &blob, &opts).verdict {
            Verdict::Infected { signature, .. } => {
                assert_eq!(signature, format!("Heuristics.Packed.{packer}"), "{case}")
            }
            other => panic!("{case}: expected the packer's name, got {other:?}"),
        }
    }
}

#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
#[test]
fn a_stub_cut_by_the_stub_budget_still_names_its_packer() {
    let mut opts = ScanOptions::default();
    opts.limits.max_pe_stub_steps = 10_000;
    assert_cut_stub_is_a_limit_or_its_packer(opts, "--max-pe-stub-steps");
}

/// Both ways the scan-wide budget ends a stub: run out during it, or before it
/// starts.
#[cfg(any(feature = "pe-emu", feature = "all-formats"))]
#[test]
fn a_stub_cut_by_the_scan_wide_budget_still_names_its_packer() {
    for steps in [10_000, 0] {
        let mut opts = ScanOptions::default();
        opts.limits.max_pe_emulation_steps = steps;
        assert_cut_stub_is_a_limit_or_its_packer(opts, "--max-pe-emulation-steps");
    }
}

/// A bound a reader notes on a member, here an SWF movie whose LZMA dictionary
/// is over 64 MiB and the object limit, and that makes enough output to reach
/// back into it, is reported as the walk's own stops are.
#[test]
fn a_bound_a_reader_notes_on_a_member_is_its_alert() {
    let mut swf = b"ZWS\x0d".to_vec();
    swf.extend_from_slice(&(1u32 << 27).to_le_bytes()); // FileLength
    swf.extend_from_slice(&16u32.to_le_bytes()); // the LZMA data's length
    swf.push(0x5d); // lc, lp, pb
    swf.extend_from_slice(&(1u32 << 27).to_le_bytes()); // the dictionary
    swf.extend_from_slice(&[0; 16]);
    let db = scanner();
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 64 * 1024;
    match analyze(&db, &swf, &opts).verdict {
        Verdict::LimitsExceeded { reason } => assert!(reason.contains("dictionary"), "{reason}"),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    opts.alert_exceeds_max = true;
    match analyze(&db, &swf, &opts).verdict {
        Verdict::Infected { signature, .. } => {
            assert_eq!(signature, "Heuristics.Limits.Exceeded.MaxFileSize")
        }
        other => panic!("expected the MaxFileSize alert, got {other:?}"),
    }
}

#[test]
fn a_real_detection_still_beats_the_limit_alert() {
    // Precedence matters: a file that both trips a budget and carries malware
    // must report the malware. Reporting "limits exceeded" instead would turn a
    // detection into a shrug.
    let hex: String = b"exav-limit-precedence-marker"
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("Test.Real:0:*:{hex}\n").as_bytes(), true);
    let db = l.build().expect("db");

    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("hit.txt", FileOptions::default()).unwrap();
    z.write_all(b"exav-limit-precedence-marker").unwrap();
    for i in 0..40 {
        z.start_file(&format!("f{i}.txt"), FileOptions::default())
            .unwrap();
        z.write_all(b"padding\n").unwrap();
    }
    let blob = z.finish().unwrap().into_inner();

    match analyze(&db, &blob, &tight(true)).verdict {
        Verdict::Infected { signature, .. } => assert_eq!(
            signature, "Test.Real",
            "the real signature must win over the limit alert"
        ),
        other => panic!("expected the real detection, got {other:?}"),
    }
}
