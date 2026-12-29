//! Size caps inside the scan must never pass as a complete scan.
//!
//! Each case here was a check that quietly ran on part of its input, or not at
//! all, while the file could still be reported `OK`: the DLP and phishing
//! heuristics above 16 MiB, the JavaScript normaliser's output cap, the UDF
//! tree of an ISO image, and the typing of a top-level input too large to
//! buffer.

use exav_core::{ScanOptions, Scanner, Verdict, analyze};
use std::io::{Cursor, Read};
#[cfg(feature = "all-formats")]
use {
    exav_core::scan_seekable,
    exav_unpack::zip_write::{FileOptions, Method, ZipWriter},
    std::io::Write,
};

/// Past the 16 MiB the DLP and phishing checks used to stop at.
const BIG: usize = 17 * 1024 * 1024;

fn filler_text(len: usize) -> Vec<u8> {
    let line = b"lorem ipsum dolor sit amet, consectetur adipiscing elit\n";
    line.iter().copied().cycle().take(len).collect()
}

fn expect_infected(v: Verdict, want: &str) {
    match v {
        Verdict::Infected { signature, .. } => assert_eq!(signature, want),
        other => panic!("expected {want}, got {other:?}"),
    }
}

fn expect_eicar(v: Verdict) {
    match v {
        Verdict::Infected { signature, .. } => assert!(
            signature.to_ascii_uppercase().contains("EICAR"),
            "unexpected signature {signature}"
        ),
        other => panic!("the payload must be reached, got {other:?}"),
    }
}

#[test]
#[cfg(feature = "dlp")]
fn dlp_counts_past_16_mib() {
    let mut data = filler_text(BIG);
    data.extend_from_slice(b"card: 4111 1111 1111 1111\n");
    let mut opts = ScanOptions::default();
    opts.structured_cc_count = Some(1);
    expect_infected(
        analyze(&Scanner::builtin(), &data, &opts).verdict,
        "Heuristics.Structured.CreditCardNumber",
    );
}

const SPOOF: &[u8] = br#"<a href="http://evil.example/login">https://www.paypal.com/signin</a>"#;

#[test]
#[cfg(feature = "phishing")]
fn phishing_checks_past_16_mib() {
    let mut data = b"<html><body><p>".to_vec();
    data.extend_from_slice(&filler_text(BIG));
    data.extend_from_slice(SPOOF);
    data.extend_from_slice(b"</p></body></html>\n");
    let mut opts = ScanOptions::default();
    opts.alert_phishing = true;
    expect_infected(
        analyze(&Scanner::builtin(), &data, &opts).verdict,
        "Heuristics.Phishing.Email.SpoofedDomain",
    );
}

#[test]
#[cfg(feature = "phishing")]
fn phishing_checks_every_link() {
    // A newsletter or a mailbox easily carries thousands of links. The check
    // used to stop at the 4096th, so a spoofed one after them was never seen.
    let mut data = b"<html><body>\n".to_vec();
    for _ in 0..5000 {
        data.extend_from_slice(b"<a href=\"http://example.com/p\">example.com</a>\n");
    }
    data.extend_from_slice(SPOOF);
    data.extend_from_slice(b"\n</body></html>\n");
    let mut opts = ScanOptions::default();
    opts.alert_phishing = true;
    expect_infected(
        analyze(&Scanner::builtin(), &data, &opts).verdict,
        "Heuristics.Phishing.Email.SpoofedDomain",
    );
}

/// The allow-list lookups of one document are as many as `--max-page-links`
/// says, 4096 by default: the scan that stops there says what it reached. The
/// links are in a comment, which the text of the document leaves out, so the
/// cap on the links of its text does not come first.
#[test]
#[cfg(feature = "phishing")]
fn a_document_past_the_allow_list_bound_says_what_was_reached() {
    let mut l = exav_core::loader::Builder::new();
    l.add_named_bytes("t.wdb", b"M:info.searscard.com:sears.com\n", false);
    let db = l.build().expect("build database");
    let link = br#"<a href="http://info.searscard.com/x">sears.com</a>"#;
    let page = |links: usize| [b"<!--".as_slice(), &link.repeat(links), b"-->"].concat();
    let scan = |links: usize, max_page_links: Option<u64>| {
        let mut opts = ScanOptions::default();
        opts.alert_phishing = true;
        if let Some(n) = max_page_links {
            opts.limits.max_page_links = n;
        }
        analyze(&db, &page(links), &opts).verdict
    };
    assert!(matches!(scan(4096, None), Verdict::Clean));
    let says = |max: &str| {
        format!(
            "more than {max} links of one document needed the phishing allow-list (--max-page-links)"
        )
    };
    match scan(4097, None) {
        Verdict::LimitsExceeded { reason } => assert_eq!(reason, says("4,096")),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    // A smaller setting stops sooner, a larger one later, and none never.
    assert!(matches!(scan(100, Some(100)), Verdict::Clean));
    match scan(101, Some(100)) {
        Verdict::LimitsExceeded { reason } => assert_eq!(reason, says("100")),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    assert!(matches!(scan(4097, Some(5000)), Verdict::Clean));
    assert!(matches!(scan(4097, Some(u64::MAX)), Verdict::Clean));
}

fn script_with_literal(len: usize) -> Vec<u8> {
    let mut data = b"eval(s);\nvar s=\"".to_vec();
    data.extend(std::iter::repeat_n(b'A', len));
    data.extend_from_slice(b"\";\n");
    data
}

#[test]
fn a_truncated_javascript_view_is_not_clean() {
    // The normalised script is cut at a quarter of the object limit. The raw
    // bytes are still scanned in full, but a signature written against the
    // normalised form cannot match past the cut, so the scan is incomplete.
    let data = script_with_literal(5 * 1024 * 1024);
    let opts = tiny_object_limit(16 * 1024 * 1024);
    match analyze(&Scanner::builtin(), &data, &opts).verdict {
        Verdict::LimitsExceeded { reason } => {
            assert!(reason.contains("--max-object-bytes"), "{reason}")
        }
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
}

#[test]
fn a_whole_javascript_view_is_clean() {
    // Past the 8 MiB the view used to stop at.
    let data = script_with_literal(20 * 1024 * 1024);
    assert_eq!(
        analyze(&Scanner::builtin(), &data, &ScanOptions::default()).verdict,
        Verdict::Clean
    );
}

/// A UDF image from the exav-unpack fixtures, where the EICAR file sits
/// deflated inside `nested/deeper/payload.zip`, so no raw pass sees it.
/// `udf_only` is a `genisoimage -udf` image with its ISO 9660 descriptors
/// blanked; `bridge` carries both trees over the same extents; `metadata` is
/// UDF 2.50 with its tree in a metadata partition.
fn udf_fixture(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/../exav-unpack/tests/fixtures/udf/{name}.iso.gz",
        env!("CARGO_MANIFEST_DIR")
    );
    let gz = exav_core::unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(Cursor::new(gz))
        .read_to_end(&mut out)
        .unwrap_or_else(|e| panic!("gunzip {p}: {e}"));
    let eicar = exav_core::unpack::eicar();
    assert!(
        !out.windows(eicar.len()).any(|w| w == eicar),
        "{name} must not expose the payload in its own bytes"
    );
    out
}

fn tiny_object_limit(max: u64) -> ScanOptions {
    let mut o = ScanOptions::default();
    o.limits.max_buffer_bytes = max;
    o
}

#[test]
#[cfg(feature = "all-formats")]
fn a_udf_only_image_is_walked() {
    // No ISO 9660 tree at all: the files are reachable through UDF only.
    let db = Scanner::builtin();
    for name in ["udf_only", "metadata"] {
        let blob = udf_fixture(name);
        expect_eicar(analyze(&db, &blob, &ScanOptions::default()).verdict);
        let size = blob.len() as u64;
        expect_eicar(
            scan_seekable(&db, Cursor::new(blob), size, &ScanOptions::default())
                .expect("scan")
                .verdict,
        );
    }
}

#[test]
#[cfg(feature = "all-formats")]
fn an_iso_too_large_to_buffer_is_walked() {
    // The volume descriptors sit at 32 KiB, past the 4 KiB a large input used
    // to be typed from, so the image was never recognised and only got the
    // literal pass.
    let db = Scanner::builtin();
    for name in ["bridge", "udf_only", "metadata"] {
        let blob = udf_fixture(name);
        let size = blob.len() as u64;
        let opts = tiny_object_limit(64 * 1024);
        assert!(size > opts.limits.max_buffer_bytes);
        expect_eicar(
            scan_seekable(&db, Cursor::new(blob), size, &opts)
                .expect("scan")
                .verdict,
        );
    }
}

#[test]
#[cfg(feature = "all-formats")]
fn walking_an_input_too_large_to_buffer_still_reports_the_limit() {
    // Something too large for the limit went unscanned (a PE's structure),
    // whatever the walk found. The loader's baseline EICAR signature is
    // ignored, so the payloads in the fixtures do not count as a find.
    let mut l = exav_core::loader::Builder::new();
    l.add_named_bytes("t.ndb", b"Zzz.Never:0:*:deadbeefdeadbeefdead\n", true);
    l.add_named_bytes("t.ign2", b"Eicar-Test-Signature\n", true);
    let db = l.build().expect("build database");
    // A stub whose ZIP magic starts nothing: the walk fails on it.
    let mut false_sfx = b"MZ".to_vec();
    false_sfx.resize(64 * 1024, 0x90);
    false_sfx.extend_from_slice(b"PK\x03\x04 not an archive");
    let size = false_sfx.len() as u64;
    match scan_seekable(
        &db,
        Cursor::new(false_sfx),
        size,
        &tiny_object_limit(16 * 1024),
    )
    .expect("scan")
    .verdict
    {
        Verdict::LimitsExceeded { .. } => {}
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    // A member of a filesystem too large to hold, with no spill, is decoded
    // again where a read needs it: nothing is left unscanned.
    let blob = udf_fixture("udf_only");
    let size = blob.len() as u64;
    let v = scan_seekable(&db, Cursor::new(blob), size, &tiny_object_limit(16 * 1024))
        .expect("scan")
        .verdict;
    assert!(matches!(v, Verdict::Clean), "{v:?}");
    // The files of an ISO 9660 tree are stored as they stand, so one past the
    // limit is read where it lies, and nothing is left unscanned.
    let blob = udf_fixture("bridge");
    let size = blob.len() as u64;
    let v = scan_seekable(&db, Cursor::new(blob), size, &tiny_object_limit(16 * 1024))
        .expect("scan")
        .verdict;
    assert!(matches!(v, Verdict::Clean), "{v:?}");
}

#[test]
#[cfg(feature = "all-formats")]
fn an_sfx_too_large_to_buffer_is_walked() {
    // An executable stub with a ZIP appended past the first 64 KiB. The member
    // is padded so deflate codes it instead of storing EICAR as it is.
    let eicar = exav_core::unpack::eicar();
    let mut z = ZipWriter::new(Cursor::new(Vec::new()));
    let deflated = FileOptions::default().method(Method::Deflated);
    z.start_file("eicar.com", deflated).unwrap();
    z.write_all(eicar).unwrap();
    z.write_all(&[b'x'; 4096]).unwrap();
    let payload = z.finish().unwrap().into_inner();

    let mut blob = b"MZ".to_vec();
    blob.resize(64 * 1024, 0x90);
    blob.extend_from_slice(&payload);
    assert!(!blob.windows(eicar.len()).any(|w| w == eicar));
    let size = blob.len() as u64;
    let opts = tiny_object_limit(16 * 1024);
    assert!(payload.len() as u64 <= opts.limits.max_buffer_bytes);
    expect_eicar(
        scan_seekable(&Scanner::builtin(), Cursor::new(blob), size, &opts)
            .expect("scan")
            .verdict,
    );
}

/// 2,000 'A', the EICAR line, 2,000 'B', compressed by plain `xz`, which
/// declares an 8 MiB dictionary.
#[cfg(feature = "all-formats")]
const XZ_EICAR: [u8; 172] = [
    0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46, 0x04, 0xc0, 0x6a, 0xe5,
    0x1f, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa3, 0xe7, 0x2c, 0x58,
    0xe0, 0x0f, 0xe4, 0x00, 0x62, 0x5d, 0x00, 0x20, 0xef, 0xfb, 0xbf, 0xfe, 0xa3, 0xb1, 0x5e, 0xe5,
    0xf8, 0x3f, 0xb2, 0xa8, 0x1d, 0x41, 0xe4, 0x02, 0xf7, 0x5b, 0x13, 0xc3, 0x65, 0xd2, 0x75, 0x29,
    0x74, 0xc7, 0x2f, 0x4c, 0x61, 0x5c, 0xc3, 0x23, 0x06, 0x9e, 0x92, 0xe6, 0x96, 0x4d, 0x75, 0x45,
    0x69, 0x97, 0x58, 0xf9, 0x14, 0xd5, 0x9d, 0x7d, 0x69, 0xba, 0x2f, 0xb0, 0xd3, 0xf5, 0x22, 0xa3,
    0x07, 0x7c, 0x7e, 0x8e, 0xee, 0xde, 0x6c, 0x56, 0xf7, 0xf2, 0x3e, 0x5a, 0x04, 0x3f, 0xbd, 0xe4,
    0x43, 0xcb, 0x30, 0x3d, 0x98, 0x1f, 0xb4, 0x3b, 0xaf, 0x5b, 0x7f, 0x06, 0x68, 0xba, 0x48, 0x1b,
    0xb7, 0xf2, 0xe5, 0xc0, 0xb3, 0x8c, 0x3c, 0x64, 0x20, 0x00, 0x00, 0x00, 0xa1, 0x1a, 0xaa, 0xc1,
    0xab, 0x8d, 0xdd, 0xf8, 0x00, 0x01, 0x86, 0x01, 0xe5, 0x1f, 0x00, 0x00, 0xef, 0x5f, 0x07, 0xc0,
    0xb1, 0xc4, 0x67, 0xfb, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
];

/// `stream`, one of `xz`'s with a block header of 20 bytes at offset 12,
/// declaring the dictionary of LZMA2 property `prop`, its header CRC-32 made
/// again.
#[cfg(feature = "all-formats")]
fn xz_declaring_dict_prop(stream: &[u8], prop: u8) -> Vec<u8> {
    let mut out = stream.to_vec();
    out[19] = prop;
    let mut crc = !0u32;
    for &b in &out[12..28] {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    out[28..32].copy_from_slice(&(!crc).to_le_bytes());
    out
}

/// An xz stream's dictionary is bounded at 64 MiB whatever `--max-object-bytes`
/// is: a stream of plain `xz` (8 MiB) is decoded and its payload found, alone
/// and carved from behind an executable, under an object limit of 64 KiB. One
/// that declares more (96 MiB) is reported, as ClamAV's alert for it.
#[test]
#[cfg(feature = "all-formats")]
fn an_xz_dictionary_is_bounded_at_64_mib_whatever_the_object_limit() {
    let db = Scanner::builtin();
    let eicar = exav_core::unpack::eicar();
    let mut opts = tiny_object_limit(64 * 1024);
    opts.object_cache_bytes = 128 * 1024;
    let behind_pe = |xz: &[u8]| {
        let mut blob = b"MZ".to_vec();
        blob.resize(2000, 0x90);
        blob.extend_from_slice(xz);
        blob
    };
    let over = xz_declaring_dict_prop(&XZ_EICAR, 29);
    for blob in [XZ_EICAR.to_vec(), behind_pe(&XZ_EICAR)] {
        let size = blob.len() as u64;
        assert!(!blob.windows(eicar.len()).any(|w| w == eicar));
        for v in [
            analyze(&db, &blob, &opts).verdict,
            scan_seekable(&db, Cursor::new(blob.clone()), size, &opts)
                .expect("scan")
                .verdict,
        ] {
            expect_eicar(v);
        }
    }
    for blob in [over.clone(), behind_pe(&over)] {
        let size = blob.len() as u64;
        for v in [
            analyze(&db, &blob, &opts).verdict,
            scan_seekable(&db, Cursor::new(blob.clone()), size, &opts)
                .expect("scan")
                .verdict,
        ] {
            assert!(
                matches!(&v, Verdict::Infected { signature, .. }
                    if signature == "Heuristics.XZ.DicSizeLimit"),
                "{v:?}"
            );
        }
    }
}

/// A YARA pattern with more matches than a search keeps ends the scan
/// `LIMITS-EXCEEDED`, and the reason names the rule and the pattern, whether
/// the object is held in memory or read from a source.
#[test]
#[cfg(feature = "yara")]
fn a_yara_pattern_past_the_match_cap_is_named_in_the_reason() {
    use exav_core::{loader, scan_seekable};
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.yar",
        br#"rule quiet { strings: $q = "never there" condition: $q }
            rule busy { strings: $v1 = "\x00\x00" condition: #v1 > 2000000 }"#,
        false,
    );
    let db = l.build().expect("build database");
    let blob = vec![0u8; 1_000_010];
    let want = "YARA rule busy: pattern $v1 has more than 1,000,000 matches";
    let reason = |v: Verdict| match v {
        Verdict::LimitsExceeded { reason } => reason,
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    };
    assert_eq!(
        reason(analyze(&db, &blob, &ScanOptions::default()).verdict),
        want
    );
    let opts = tiny_object_limit(64 * 1024);
    let size = blob.len() as u64;
    assert!(size > opts.limits.max_buffer_bytes);
    let streamed = scan_seekable(&db, Cursor::new(blob), size, &opts).expect("scan");
    assert_eq!(reason(streamed.verdict), want);
}

/// A regexp pattern whose searches run out of `--max-regex-steps` ends the scan
/// `LIMITS-EXCEEDED`, and the reason names the rule, the pattern and the flag.
#[test]
#[cfg(feature = "yara")]
fn a_yara_regexp_out_of_steps_is_named_in_the_reason() {
    use exav_core::loader;
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.yar",
        br#"rule quiet { strings: $q = "never there" condition: $q }
            rule letters { strings: $r = /a[a-z]{0,60}z/ condition: #r > 1000000 }"#,
        false,
    );
    let db = l.build().expect("build database");
    let blob = [&[b'a'; 50][..], b"z"].concat().repeat(4000);
    let mut opts = ScanOptions::default();
    // 1,000 steps for an object under the 50 MiB floor.
    opts.max_regex_steps = Some(20);
    match analyze(&db, &blob, &opts).verdict {
        Verdict::LimitsExceeded { reason } => assert_eq!(
            reason,
            "YARA rule letters: pattern $r ran out of --max-regex-steps"
        ),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
}

/// A rule set that runs out of condition steps ends the scan `LIMITS-EXCEEDED`
/// unless a rule matched, and the reason names the rule that took the budget
/// to zero, whether the object is held in memory or read from a source.
#[test]
#[cfg(feature = "yara")]
fn the_yara_rule_that_spends_the_step_budget_is_named_in_the_reason() {
    use exav_core::{loader, scan_seekable};
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.yar",
        br#"rule quiet { strings: $q = "never there" condition: $q }
            rule runaway { condition: for any i in (0..200000000) : ( i == 199999999 ) }"#,
        false,
    );
    let db = l.build().expect("build database");
    let blob = vec![0u8; 100_000];
    let want = "YARA rule runaway: condition ran out of --max-yara-steps";
    let reason = |v: Verdict| match v {
        Verdict::LimitsExceeded { reason } => reason,
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    };
    assert_eq!(
        reason(analyze(&db, &blob, &ScanOptions::default()).verdict),
        want
    );
    match exav_core::analyze_all_with_outcome(&db, &blob, &ScanOptions::default()).1 {
        exav_core::AllMatchOutcome::LimitsExceeded(r) => assert_eq!(r, want),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    let opts = tiny_object_limit(16 * 1024);
    let size = blob.len() as u64;
    assert!(size > opts.limits.max_buffer_bytes);
    let streamed = scan_seekable(&db, Cursor::new(blob), size, &opts).expect("scan");
    assert_eq!(reason(streamed.verdict), want);
}

/// `--max-yara-steps` is 20,000,000 by default, under `--clamav-compat` too.
#[test]
fn the_yara_step_budget_defaults_to_twenty_million() {
    assert_eq!(ScanOptions::default().max_yara_steps, Some(20_000_000));
    assert_eq!(
        ScanOptions::clamav_compat().max_yara_steps,
        Some(20_000_000)
    );
}

/// A condition that needs more than `max_yara_steps` ends the scan
/// `LIMITS-EXCEEDED` and the reason names the rule and the flag; with `None`
/// the same rule runs to its end and matches.
#[test]
#[cfg(feature = "yara")]
fn the_yara_step_budget_is_set_by_the_option() {
    use exav_core::loader;
    let mut l = loader::Builder::new();
    l.add_named_bytes(
        "t.yar",
        br#"rule counted { condition: for any i in (0..5000) : ( i == 4999 ) }"#,
        false,
    );
    let db = l.build().expect("build database");
    let blob = vec![0u8; 1000];
    let mut opts = ScanOptions::default();
    opts.max_yara_steps = Some(100);
    match analyze(&db, &blob, &opts).verdict {
        Verdict::LimitsExceeded { reason } => assert_eq!(
            reason,
            "YARA rule counted: condition ran out of --max-yara-steps"
        ),
        other => panic!("expected LIMITS-EXCEEDED, got {other:?}"),
    }
    opts.max_yara_steps = None;
    expect_infected(analyze(&db, &blob, &opts).verdict, "YARA.counted");
}

/// A PDF value nested past the depth the parser reads is not read, so the scan
/// is not OK; one within it is read, scripts and links included.
#[test]
#[cfg(feature = "all-formats")]
fn a_pdf_value_nested_past_the_reader_depth_is_not_reported_clean() {
    let pdf = |levels: usize| {
        format!(
            "%PDF-1.7\n7 0 obj\n<< /A {}<< /S /JavaScript /JS (app.alert\\(1\\)) >>{} >>\nendobj\n\
             trailer\n<< /Root 7 0 R >>\n%%EOF\n",
            "[".repeat(levels),
            "]".repeat(levels)
        )
        .into_bytes()
    };
    let db = Scanner::builtin();
    let verdict = |levels| analyze(&db, &pdf(levels), &ScanOptions::default()).verdict;
    for levels in [5, 100, 500] {
        assert!(
            matches!(verdict(levels), Verdict::Clean),
            "{levels} levels: {:?}",
            verdict(levels)
        );
    }
    let want = "PDF object 7: a value nested past 512 levels is not read";
    match verdict(600) {
        Verdict::Unscannable { reason } => assert!(reason.contains(want), "{reason}"),
        other => panic!("600 levels: {other:?}"),
    }
}
