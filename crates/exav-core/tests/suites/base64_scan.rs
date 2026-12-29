//! End-to-end test for the base64-embedded-executable scan: a text/script
//! carrier that stashes a PE as a base64 string (the PowerShell reflective-loader
//! pattern) is detected when, and only when, `decode_base64` is on.

use base64::Engine;
use exav_core::{ScanOptions, Scanner, Verdict, analyze};
use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};

// The standard EICAR test string: the built-in DB carries a signature for it.
// Assembled at runtime; see `exav_core::unpack::eicar` for why it is never a
// literal anywhere in this tree.
fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

/// A minimal but structurally valid PE (MZ + e_lfanew → `PE\0\0`) that embeds the
/// EICAR string, padded so its base64 encoding exceeds the scan's minimum run.
fn eicar_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 2048];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\x00\x00");
    pe[0x80..0x80 + eicar().len()].copy_from_slice(eicar());
    pe
}

fn script_with_base64(pe: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(pe);
    format!(
        "# dropper\r\n$PEBytes = \"{b64}\"\r\nInvoke-ReflectivePEInjection -PEBytes $PEBytes\r\n"
    )
    .into_bytes()
}

#[test]
fn base64_embedded_pe_detected_by_default() {
    let db = Scanner::builtin();
    let blob = script_with_base64(&eicar_pe());
    match analyze(&db, &blob, &ScanOptions::default()).verdict {
        Verdict::Infected { signature, .. } => {
            assert!(
                signature.to_ascii_lowercase().contains("eicar"),
                "expected EICAR from the decoded PE, got {signature}"
            );
        }
        other => panic!("expected the base64-embedded PE to be detected, got {other:?}"),
    }
}

/// The `.sfp` allowlist applies to every object, a payload decoded out of
/// another included: the PE whose SHA-256 is on it is not reported, and the
/// carrier is then clean.
#[test]
fn an_allowlisted_decoded_payload_is_not_reported() {
    use sha2::{Digest, Sha256};
    // Not a multiple of 3 bytes: its base64 ends in padding, and the hash
    // matches only if the bytes before it are decoded too.
    let pe = eicar_pe();
    assert_ne!(pe.len() % 3, 0);
    let sha: String = Sha256::digest(&pe)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut b = exav_core::loader::Builder::new();
    b.add_named_bytes(
        "x.sfp",
        format!("{sha}:{}:Allowed.Pe\n", pe.len()).as_bytes(),
        false,
    );
    let db = b.build().unwrap();
    let blob = script_with_base64(&pe);
    let v = analyze(&db, &blob, &ScanOptions::default()).verdict;
    assert!(matches!(v, Verdict::Clean), "{v:?}");
    // The entry is what clears it.
    assert!(matches!(
        analyze(&Scanner::builtin(), &blob, &ScanOptions::default()).verdict,
        Verdict::Infected { .. }
    ));
}

#[test]
fn base64_scan_off_leaves_it_clean() {
    // With decoding disabled (as under --clamav-compat / --no-base64) the base64
    // text is inert: the PE never materializes, so the script scans clean.
    let db = Scanner::builtin();
    let blob = script_with_base64(&eicar_pe());
    let mut opts = ScanOptions::default();
    opts.decode_base64 = false;
    assert!(
        matches!(analyze(&db, &blob, &opts).verdict, Verdict::Clean),
        "base64 scan disabled should leave the carrier clean"
    );
}

// ---- What the scan decodes, and what it says when it stops ------------------

/// A decoy: it starts as an executable, so the scan decodes it, and it is none.
fn decoy() -> Vec<u8> {
    let mut d = vec![0u8; 2048];
    d[0] = b'M';
    d[1] = b'Z';
    d
}

/// A PE that is valid and holds nothing.
fn clean_pe() -> Vec<u8> {
    let mut pe = vec![0u8; 2048];
    pe[0] = b'M';
    pe[1] = b'Z';
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\x00\x00");
    pe
}

fn script_with_all(runs: &[Vec<u8>]) -> Vec<u8> {
    let mut s = String::from("# dropper\r\n");
    for (i, r) in runs.iter().enumerate() {
        let b64 = base64::engine::general_purpose::STANDARD.encode(r);
        s.push_str(&format!("$p{i} = \"{b64}\"\r\n"));
    }
    s.into_bytes()
}

fn verdict_of(blob: &[u8]) -> Verdict {
    let eicar = eicar();
    assert!(
        !blob.windows(eicar.len()).any(|w| w == eicar),
        "the string must not be in the file's bytes"
    );
    analyze(&Scanner::builtin(), blob, &ScanOptions::default()).verdict
}

fn limited(v: &Verdict) -> bool {
    matches!(v, Verdict::LimitsExceeded { reason } if reason.contains("base64"))
}

#[test]
fn a_payload_behind_many_decoys_is_found_or_the_scan_says_it_stopped() {
    let payload = eicar_pe();
    // Within the number of runs it tries.
    let mut runs = vec![decoy(); 20];
    runs.push(payload.clone());
    assert!(matches!(
        verdict_of(&script_with_all(&runs)),
        Verdict::Infected { .. }
    ));
    // Past it: not a clean file.
    let mut runs = vec![decoy(); 80];
    runs.push(payload);
    let v = verdict_of(&script_with_all(&runs));
    assert!(limited(&v), "{v:?}");
}

#[test]
fn a_payload_behind_many_executables_is_found_or_the_scan_says_it_stopped() {
    let payload = eicar_pe();
    let mut runs = vec![clean_pe(); 5];
    runs.push(payload.clone());
    assert!(matches!(
        verdict_of(&script_with_all(&runs)),
        Verdict::Infected { .. }
    ));
    let mut runs = vec![clean_pe(); 12];
    runs.push(payload);
    let v = verdict_of(&script_with_all(&runs));
    assert!(limited(&v), "{v:?}");
}

/// The three numbers are `Limits`: a lower one stops the scan before the
/// payload and says so, `u64::MAX` (`off`) takes it.
/// A ZIP of deflated EICAR, whose base64 is under the 1400 characters from
/// which a text's runs are decoded.
fn small_zip() -> Vec<u8> {
    use std::io::Write;
    let deflated = FileOptions::default().method(Method::Deflated);
    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("e.com", deflated).unwrap();
    z.write_all(&[eicar(), b"\n"].concat().repeat(40)).unwrap();
    z.finish().unwrap().into_inner()
}

#[test]
fn the_base64_limits_are_limits() {
    let db = Scanner::builtin();
    let scan = |blob: &[u8], set: &dyn Fn(&mut ScanOptions)| {
        let mut opts = ScanOptions::default();
        set(&mut opts);
        analyze(&db, blob, &opts).verdict
    };
    let found = |v: &Verdict| matches!(v, Verdict::Infected { .. });

    let mut runs = vec![decoy(); 3];
    runs.push(eicar_pe());
    let behind_decoys = script_with_all(&runs);
    let tries = |n: u64| scan(&behind_decoys, &|o| o.limits.max_base64_runs = n);
    assert!(limited(&tries(3)), "{:?}", tries(3));
    assert!(found(&tries(4)));
    assert!(found(&tries(u64::MAX)));

    let mut runs = vec![clean_pe(); 2];
    runs.push(eicar_pe());
    let behind_pes = script_with_all(&runs);
    let payloads = |n: u64| scan(&behind_pes, &|o| o.limits.max_base64_payloads = n);
    assert!(limited(&payloads(2)), "{:?}", payloads(2));
    assert!(found(&payloads(3)));
    assert!(found(&payloads(u64::MAX)));

    let uri = |mime: &str, d: &[u8]| {
        let b64 = base64::engine::general_purpose::STANDARD.encode(d);
        format!("<a href=\"data:{mime};base64,{b64}\">x</a>")
    };
    // Too short for a base64 run of a text: only the page's assets reach it.
    let small_zip = small_zip();
    let png = [&b"\x89PNG\r\n\x1a\n"[..], &[7u8; 120]].concat();
    let page = format!(
        "<html><body>{}{}{}</body></html>",
        uri("image/png", &png),
        uri("image/png", &png[..100]),
        uri("application/zip", &small_zip)
    );
    assert!(page.len() < 1400, "{}", page.len());
    let eicar = eicar();
    assert!(!page.as_bytes().windows(eicar.len()).any(|w| w == eicar));
    let assets = |n: u64| scan(page.as_bytes(), &|o| o.limits.max_page_assets = n);
    assert!(limited(&assets(2)), "{:?}", assets(2));
    assert!(found(&assets(3)));
    assert!(found(&assets(u64::MAX)));
}

#[test]
fn a_script_behind_a_long_run_of_high_bytes_is_still_read_as_text() {
    let mut blob = vec![0xE9u8; 4000];
    blob.extend_from_slice(b"\r\n");
    blob.extend_from_slice(&script_with_base64(&eicar_pe()));
    // Text over most of the file, and bytes over the start of it.
    let mut long = blob.clone();
    long.extend_from_slice(&vec![b'#'; 20000]);
    assert!(
        matches!(verdict_of(&long), Verdict::Infected { .. }),
        "{:?}",
        verdict_of(&long)
    );
}

/// A ZIP with a member of deflated EICAR and a member of bytes that do not
/// compress, which is also how it comes to be long enough for the scan to read.
fn zip_with_payload() -> Vec<u8> {
    use std::io::Write;
    let deflated = FileOptions::default().method(Method::Deflated);
    let stored = FileOptions::default().method(Method::Stored);
    let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("e.com", deflated).unwrap();
    z.write_all(&[eicar(), b"\n"].concat().repeat(40)).unwrap();
    z.start_file("pad.bin", stored).unwrap();
    let mut x = 0x2545_f491u32;
    let pad: Vec<u8> = (0..1500)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect();
    z.write_all(&pad).unwrap();
    z.finish().unwrap().into_inner()
}

#[test]
fn a_zip_in_base64_in_a_script_is_opened() {
    let b64 = base64::engine::general_purpose::STANDARD.encode(zip_with_payload());
    let blob = format!("var z = atob(\"{b64}\");\r\nsave(z, 'invoice.zip');\r\n").into_bytes();
    assert!(
        matches!(verdict_of(&blob), Verdict::Infected { .. }),
        "{:?}",
        verdict_of(&blob)
    );
}

/// A base64 archive that decodes to more than `--max-object-bytes` is not
/// opened, and the scan says so: it does not read as clean.
#[test]
fn a_base64_archive_over_the_object_limit_is_a_limit() {
    let zip = zip_with_payload();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&zip);
    let blob = format!("var z = atob(\"{b64}\");\r\nsave(z, 'invoice.zip');\r\n").into_bytes();
    let db = Scanner::builtin();
    let scan = |cap: u64| {
        let mut opts = ScanOptions::default();
        opts.limits.max_buffer_bytes = cap;
        analyze(&db, &blob, &opts).verdict
    };
    let under = scan(zip.len() as u64);
    assert!(matches!(under, Verdict::Infected { .. }), "{under:?}");
    // Whatever its length, short of the run's size by one, two or three bytes.
    for short in 1..=3 {
        let over = scan(zip.len() as u64 - short);
        assert!(
            matches!(&over, Verdict::LimitsExceeded { reason }
                if reason.contains("base64") && reason.contains("--max-object-bytes")),
            "{short}: {over:?}"
        );
    }
}

/// A `data:` URI or element body of a page that decodes to more than
/// `--max-object-bytes` is not opened, and the scan says so: it does not read
/// as clean.
#[test]
fn a_page_asset_over_the_object_limit_is_a_limit() {
    let zip = small_zip();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&zip);
    assert!(b64.len() < 1400, "{}", b64.len());
    // Word 2003 XML pages, not read as HTML, whose script views a cap this low
    // would cut first.
    let wrap = |body: &str| {
        format!(
            r#"<?xml version="1.0"?><?mso-application progid="Word.Document"?><w:wordDocument xmlns:w="urn:w">{body}</w:wordDocument>"#
        )
        .into_bytes()
    };
    let pages = [
        wrap(&format!(r#"<w:binData w:name="a.zip">{b64}</w:binData>"#)),
        wrap(&format!(
            r#"<w:hlink w:dest="data:application/zip;base64,{b64}"/>"#
        )),
    ];
    let db = Scanner::builtin();
    for page in &pages {
        let scan = |cap: u64| {
            let mut opts = ScanOptions::default();
            opts.limits.max_buffer_bytes = cap;
            analyze(&db, page, &opts).verdict
        };
        let under = scan(zip.len() as u64);
        assert!(matches!(under, Verdict::Infected { .. }), "{under:?}");
        for cap in [zip.len() as u64 - 1, zip.len() as u64 - 3] {
            let over = scan(cap);
            assert!(
                matches!(&over, Verdict::LimitsExceeded { reason }
                    if reason.contains("base64") && reason.contains("--max-object-bytes")),
                "cap {cap}: {over:?}"
            );
        }
    }
}

#[test]
fn a_zip_in_a_data_uri_of_a_page_is_opened() {
    let b64 = base64::engine::general_purpose::STANDARD.encode(zip_with_payload());
    let blob = format!(
        "<html><body><a download=\"invoice.zip\" href=\"data:application/zip;base64,{b64}\">invoice</a></body></html>"
    )
    .into_bytes();
    assert!(
        matches!(verdict_of(&blob), Verdict::Infected { .. }),
        "{:?}",
        verdict_of(&blob)
    );
}

/// An SVG is no page, and what its `data:` URIs hold is read all the same.
#[test]
fn a_data_uri_of_an_svg_is_decoded() {
    let hidden: String = exav_core::unpack::eicar()
        .iter()
        .map(|b| format!("%{b:02x}"))
        .collect();
    let blob = format!(
        "<?xml version=\"1.0\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\">\
         <style>a{{}}</style><image href=\"data:text/plain,{hidden}\"/></svg>\n"
    )
    .into_bytes();
    assert!(
        matches!(verdict_of(&blob), Verdict::Infected { .. }),
        "{:?}",
        verdict_of(&blob)
    );
}

#[test]
fn a_run_that_only_starts_like_a_zip_is_not_an_archive() {
    // PK\x03\x04 and noise: a coincidence of four bytes must not make a file
    // that fails to open.
    let mut noise = b"PK\x03\x04".to_vec();
    noise.resize(2000, 0x41);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&noise);
    let blob = format!("var z = \"{b64}\";\r\n").into_bytes();
    assert!(
        matches!(verdict_of(&blob), Verdict::Clean),
        "{:?}",
        verdict_of(&blob)
    );
}

/// A script as Microsoft's Script Encoder writes it (the published test vector
/// of the decoder): `CreateObject("WScript.Shell")` and a call, once decoded.
const ENCODED_SCRIPT: &[u8] = b"\x23\x40\x7e\x5e\x41\x41\x41\x41\x41\x41\x3d\x3d\x6a\x7f\x59\x7e\x6b\x50\x7b\x50\x5a\x4d\x2b\x6d\x4f\x2b\x7d\x34\x25\x2b\x31\x59\x63\x45\x71\x3f\x6d\x4d\x72\x77\x44\x52\x3f\x34\x6e\x73\x56\x72\x23\x40\x23\x40\x26\x64\x52\x5d\x3b\x09\x50\x45\x6d\x6d\x73\x6d\x63\x2b\x61\x6e\x72\x40\x23\x40\x26\x6e\x2d\x6d\x56\x63\x4a\x38\x51\x38\x4a\x62\x40\x23\x40\x26\x42\x42\x42\x42\x42\x42\x3d\x3d\x5e\x23\x7e\x40";

/// An encoded script in a page is decoded and scanned wherever it lies in the
/// page, past the start that file typing reads too, in a page held in memory
/// and in one read through a cache.
#[test]
fn an_encoded_script_in_a_page_is_decoded_wherever_it_lies() {
    use exav_core::{loader, scan_seekable};
    let hex: String =
        br#"CreateObject("WScript.Shell")"#.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("Test.Script:0:*:{hex}\n").as_bytes(), true);
    let db = l.build().unwrap();
    let page = |gap: usize, script: &[u8]| {
        let mut p = b"<html><body><script language=\"VBScript.Encode\">".to_vec();
        p.extend(std::iter::repeat_n(b' ', gap));
        p.extend_from_slice(script);
        p.extend_from_slice(b"</script></body></html>");
        p
    };
    let verdicts = |file: &[u8]| {
        let mut o = ScanOptions::default();
        o.limits.max_buffer_bytes = file.len() as u64 / 2;
        let streamed = scan_seekable(
            &db,
            std::io::Cursor::new(file.to_vec()),
            file.len() as u64,
            &o,
        )
        .unwrap()
        .verdict;
        [
            analyze(&db, file, &ScanOptions::default()).verdict,
            streamed,
        ]
    };
    // At the start, past it, and far past it.
    for gap in [0, 5 << 20, 12 << 20] {
        for v in verdicts(&page(gap, ENCODED_SCRIPT)) {
            assert!(matches!(v, Verdict::Infected { .. }), "gap {gap}: {v:?}");
        }
    }
    // The same page with no script in it, and with one that is cut: nothing
    // is found (a page read through a cache is also said not fully scanned).
    let cut = &ENCODED_SCRIPT[..ENCODED_SCRIPT.len() - 8];
    for script in [&b""[..], cut] {
        let [held, streamed] = verdicts(&page(5 << 20, script));
        assert!(matches!(held, Verdict::Clean), "{held:?}");
        assert!(
            !matches!(streamed, Verdict::Infected { .. }),
            "{streamed:?}"
        );
    }
}

/// An encoded script past the start of a text that is no page is decoded as
/// the one in the start is: whatever `--decode` says, not when the format is
/// not allowed, and the number of them has a limit message of its own.
#[test]
fn an_encoded_script_in_a_script_text_past_the_start_is_decoded_whatever_decode_says() {
    use exav_core::{loader, scan_seekable};
    let hex: String =
        br#"CreateObject("WScript.Shell")"#.iter().map(|b| format!("{b:02x}")).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.ndb", format!("Test.Script:0:*:{hex}\n").as_bytes(), true);
    let db = l.build().unwrap();
    let text = |gap: usize, scripts: usize| {
        let mut t = b"WScript.Echo \"hello\"\r\n".to_vec();
        t.extend(b"' filler line of a script\r\n".iter().cycle().take(gap));
        for _ in 0..scripts {
            t.extend_from_slice(ENCODED_SCRIPT);
            t.extend_from_slice(b"\r\n");
        }
        t
    };
    let scan = |file: &[u8], opts: &ScanOptions| {
        let mut streamed = opts.clone();
        streamed.limits.max_buffer_bytes = file.len() as u64 / 2;
        let held = analyze(&db, file, opts).verdict;
        let cached = scan_seekable(
            &db,
            std::io::Cursor::new(file.to_vec()),
            file.len() as u64,
            &streamed,
        )
        .unwrap()
        .verdict;
        [held, cached]
    };
    let mut off = ScanOptions::default();
    off.decode_base64 = false;
    for v in scan(&text(5 << 20, 1), &off) {
        assert!(matches!(v, Verdict::Infected { .. }), "{v:?}");
    }
    // Not when the format is not one that may be opened.
    let mut refused = off.clone();
    refused.limits.allowed_formats = Some(std::collections::BTreeSet::from([
        exav_core::unpack::Format::Zip,
    ]));
    for v in scan(&text(5 << 20, 1), &refused) {
        assert!(!matches!(v, Verdict::Infected { .. }), "{v:?}");
    }
    // More of them than are decoded: said so, in words about them.
    let builtin = Scanner::builtin();
    let mut two = ScanOptions::default();
    two.limits.max_page_assets = 1;
    let file = text(5 << 20, 2);
    match analyze(&builtin, &file, &two).verdict {
        Verdict::LimitsExceeded { reason } => {
            assert!(reason.contains("Script Encoder"), "{reason}");
            assert!(!reason.contains("base64"), "{reason}");
        }
        v => panic!("{v:?}"),
    }
    two.limits.max_page_assets = 2;
    assert!(matches!(
        analyze(&builtin, &file, &two).verdict,
        Verdict::Clean
    ));
    // Scripts in the start are read as Script Encoder files are, which has
    // no such number: they are not decoded a second time.
    two.limits.max_page_assets = 1;
    let early = text(1000, 2);
    assert!(matches!(
        analyze(&builtin, &early, &two).verdict,
        Verdict::Clean
    ));
}

#[test]
fn a_small_script_behind_a_block_of_high_bytes_is_read_as_text() {
    // Under one sample, and a fifth of it bytes that are not text.
    let mut blob = vec![0xE9u8; 500];
    blob.extend_from_slice(b"\r\n");
    blob.extend_from_slice(&script_with_base64(&eicar_pe()));
    assert!(blob.len() < 8192);
    assert!(
        matches!(verdict_of(&blob), Verdict::Infected { .. }),
        "{:?}",
        verdict_of(&blob)
    );
}
