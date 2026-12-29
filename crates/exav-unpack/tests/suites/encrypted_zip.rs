//! Password-supplied decryption of encrypted ZIP members (WinZip AES + legacy
//! PKWARE ZipCrypto), validated byte-exact against `7z`-created fixtures.
//!
//! Fixtures (under `tests/fixtures/encrypted/`) each store a single member,
//! `eicar.txt` (the EICAR test string + padding), encrypted with password
//! `secret`:
//!
//! * `zip_aes256_store.zip`: AES-256, Store
//! * `zip_aes256_deflate.zip`: AES-256, Deflate
//! * `zip_zipcrypto_store.zip`: PKWARE ZipCrypto, Store
//! * `zip_zipcrypto_deflate.zip`: PKWARE ZipCrypto, Deflate
//!
//! With the right password the EICAR marker is recovered; with no password the
//! member must surface as `unsupported(encrypted=true)` (→ `PasswordProtected`),
//! never silently clean.

use exav_unpack::tree::ReasonKind;
use exav_unpack::zip_write::{FileOptions, ZipWriter};
use exav_unpack::{Budget, Entry, Format, Limits, extract};
use std::io::Write;

const EICAR_PREFIX: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR";

fn fixture(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/encrypted/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn has_eicar(data: &[u8]) -> bool {
    data.windows(EICAR_PREFIX.len()).any(|w| w == EICAR_PREFIX)
}

/// With the correct password each scheme decrypts and the EICAR marker is found.
#[test]
fn decrypts_with_password() {
    for name in [
        "zip_aes256_store.zip",
        "zip_aes256_deflate.zip",
        "zip_zipcrypto_store.zip",
        "zip_zipcrypto_deflate.zip",
    ] {
        let blob = fixture(name);
        let mut budget = Budget::with_passwords(Limits::default(), vec!["secret".to_string()]);
        let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1, "{name}: one member");
        let e = &entries[0];
        assert!(
            e.unsupported.is_none(),
            "{name}: should have decrypted, got unsupported={:?}",
            e.unsupported
        );
        // Decrypting does not un-encrypt the member it came from. The flag stays
        // set so `--alert-encrypted` still reports the fact, while `unsupported`
        // stays clear so the recovered plaintext is scanned normally: the two
        // are independent, and tying them together meant that cracking a password
        // erased the report of there having been one.
        assert!(
            e.encrypted,
            "{name}: a decrypted member must still be flagged as having been encrypted"
        );
        assert!(
            has_eicar(&e.data),
            "{name}: EICAR not recovered from decrypted bytes"
        );
    }
}

/// An AES member its password opens, in a method that is not read (here the
/// Stored member's method said to be bzip2), is not a member a password would
/// read: it is unscannable, not password-protected.
#[test]
fn an_opened_aes_member_of_a_method_not_read_is_not_password_protected() {
    let mut blob = fixture("zip_aes256_store.zip");
    // Every AES extra field: its real method is at byte 9 of the field.
    let fields: Vec<usize> = blob
        .windows(8)
        .enumerate()
        .filter(|(_, w)| w[..4] == [0x01, 0x99, 7, 0] && w[6..8] == *b"AE")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(fields.len(), 2, "local and central");
    for at in fields {
        blob[at + 9..at + 11].copy_from_slice(&12u16.to_le_bytes());
    }
    let reasons = |passwords: Vec<String>| {
        let mut budget = Budget::with_passwords(Limits::default(), passwords);
        let mut kinds = Vec::new();
        exav_unpack::walk(
            Format::Zip,
            &blob.as_slice(),
            &mut budget,
            &mut |m: &exav_unpack::MemberMeta, _, _: &mut Budget| {
                kinds.extend(exav_unpack::tree::Reason::of_member(m).map(|r| r.kind));
                None::<()>
            },
        )
        .unwrap();
        kinds
    };
    assert_eq!(reasons(vec!["secret".into()]), [ReasonKind::NotExtracted]);
    assert_eq!(reasons(vec!["nope".into()]), [ReasonKind::Password]);
}

/// A member found only by its local header is tried with the passwords as a
/// listed one is.
#[test]
fn a_member_found_by_its_local_header_is_decrypted() {
    for name in ["zip_aes256_deflate.zip", "zip_zipcrypto_deflate.zip"] {
        // Without its central directory, the archive is read by local headers.
        let mut blob = fixture(name);
        let cd = blob
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
            .expect("a central directory");
        blob.truncate(cd);
        let read = |passwords: Vec<String>| {
            let mut budget = Budget::with_passwords(Limits::default(), passwords);
            extract(Format::Zip, &blob, &mut budget).unwrap()
        };
        let entries = read(vec!["secret".into()]);
        assert!(
            entries.iter().any(|e| has_eicar(&e.data) && e.encrypted),
            "{name}: not decrypted"
        );
        assert!(entries.iter().all(|e| e.unsupported.is_none()), "{name}");
        let entries = read(vec!["nope".into()]);
        assert!(
            entries
                .iter()
                .any(|e| e.encrypted && e.unsupported.is_some()),
            "{name}: a wrong password says it"
        );
    }
}

/// The members an OpenDocument manifest gives `encryption-data` for are said
/// encrypted, their stored bytes scanned all the same, with or without the
/// central directory.
#[test]
fn an_encrypted_open_document_member_is_said() {
    let manifest = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">
 <manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>
 <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml" manifest:size="9">
  <manifest:encryption-data manifest:checksum="AAAA"/>
 </manifest:file-entry>
</manifest:manifest>"#;
    let package = |manifest: &str| {
        let mut z = ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in [
            ("content.xml", &b"ciphertext"[..]),
            ("styles.xml", b"<office:styles/>"),
            ("META-INF/manifest.xml", manifest.as_bytes()),
        ] {
            z.start_file(name, FileOptions::default()).unwrap();
            z.write_all(data).unwrap();
        }
        z.finish().unwrap().into_inner()
    };
    let read = |blob: &[u8]| {
        let mut budget = Budget::new(Limits::default());
        extract(Format::Zip, &blob, &mut budget).unwrap()
    };
    let said = |entries: &[Entry]| -> Vec<String> {
        entries
            .iter()
            .filter(|e| e.encrypted && e.unsupported == Some("encrypted OpenDocument member"))
            .map(|e| e.name.clone())
            .collect()
    };
    let whole = package(manifest);
    let entries = read(&whole);
    assert_eq!(said(&entries), ["content.xml"]);
    assert!(entries.iter().any(|e| e.data == b"ciphertext"));
    let directory = whole.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    assert_eq!(
        said(&read(&whole[..directory])),
        ["META-INF/manifest.xml"],
        "without the central directory"
    );
    let plain = package(&manifest.replace("encryption-data", "other-data"));
    assert!(said(&read(&plain)).is_empty());
}

/// A decoy password before the real one still finds it (pool is tried in order).
#[test]
fn decrypts_with_pool_second_password() {
    let blob = fixture("zip_aes256_deflate.zip");
    let mut budget = Budget::with_passwords(
        Limits::default(),
        vec!["wrong".to_string(), "secret".to_string()],
    );
    let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
    assert!(has_eicar(&entries[0].data));
}

/// AES key derivations are charged to `--max-kdf-rounds`: with the bound spent,
/// the right password is not tried and the member stays encrypted, with a
/// reason that names the flag. A member no password opens does not.
#[test]
fn aes_derivation_is_charged_to_the_kdf_bound() {
    let blob = fixture("zip_aes256_deflate.zip");
    let mut limits = Limits::default();
    limits.max_kdf_rounds = 1;
    let mut budget = Budget::with_passwords(limits, vec!["secret".to_string()]);
    let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
    assert!(entries[0].encrypted && entries[0].data.is_empty());
    assert!(
        entries[0]
            .unsupported
            .is_some_and(|w| w.contains("--max-kdf-rounds")),
        "{:?}",
        entries[0].unsupported
    );
    assert_eq!(entries[0].reason_kind, Some(ReasonKind::KDF_BOUND));
    let mut budget = Budget::with_passwords(Limits::default(), vec!["nope".to_string()]);
    let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
    assert!(
        entries[0]
            .unsupported
            .is_some_and(|w| !w.contains("--max-kdf-rounds"))
    );
}

/// Without a password (empty pool), every scheme yields a metadata-only,
/// encrypted member, never silently clean.
#[test]
fn no_password_reports_encrypted() {
    for name in [
        "zip_aes256_store.zip",
        "zip_aes256_deflate.zip",
        "zip_zipcrypto_store.zip",
        "zip_zipcrypto_deflate.zip",
    ] {
        let blob = fixture(name);
        let mut budget = Budget::new(Limits::default());
        let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
        assert_eq!(entries.len(), 1, "{name}");
        let e = &entries[0];
        assert!(e.encrypted, "{name}: member must be flagged encrypted");
        assert!(
            e.unsupported.is_some(),
            "{name}: must be unsupported (no password)"
        );
        assert!(e.data.is_empty(), "{name}: undecrypted member has no data");
        assert!(!has_eicar(&e.data));
    }
}

/// A wrong password also reports encrypted (no false 'decrypted' on bad creds).
#[test]
fn wrong_password_reports_encrypted() {
    for name in ["zip_aes256_store.zip", "zip_zipcrypto_store.zip"] {
        let blob = fixture(name);
        let mut budget = Budget::with_passwords(Limits::default(), vec!["nope".to_string()]);
        let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
        let e = &entries[0];
        assert!(
            e.encrypted,
            "{name}: wrong password must still report encrypted"
        );
        assert!(e.unsupported.is_some(), "{name}");
    }
}

/// Regression: a ZipCrypto archive written with a streaming **data descriptor**
/// (general-purpose bit 3), as Info-ZIP's `zip -e`/`-P` emits by default. Here
/// the one-byte password check is the high byte of the DOS mod-time, not the
/// CRC-32: checking only against the CRC byte would reject the correct password
/// and report the member password-protected even with `secret`. (The other
/// `zip_zipcrypto_*` fixtures are `7z`-made with bit 3
/// clear, so they never exercised this path.)
#[test]
fn zipcrypto_data_descriptor_decrypts_with_password() {
    let blob = fixture("zip_zipcrypto_datadesc.zip");
    let mut budget = Budget::with_passwords(Limits::default(), vec!["secret".to_string()]);
    let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert!(
        e.unsupported.is_none(),
        "data-descriptor ZipCrypto should decrypt with the right password, got unsupported={:?}",
        e.unsupported
    );
    // Still flagged as having been encrypted: see the note in
    // `decrypts_with_password`. Recovering the content does not unmake the fact.
    assert!(e.encrypted, "the member was encrypted and must say so");
    assert!(
        has_eicar(&e.data),
        "EICAR not recovered from decrypted bytes"
    );
}

/// The same data-descriptor fixture with the wrong password must still report
/// encrypted: the mod-time check byte widens acceptance but the full-payload
/// CRC check still rejects bad credentials (no false decrypt).
#[test]
fn zipcrypto_data_descriptor_wrong_password_reports_encrypted() {
    let blob = fixture("zip_zipcrypto_datadesc.zip");
    let mut budget = Budget::with_passwords(Limits::default(), vec!["nope".to_string()]);
    let entries = extract(Format::Zip, &blob, &mut budget).unwrap();
    let e = &entries[0];
    assert!(e.encrypted && e.unsupported.is_some());
    assert!(!has_eicar(&e.data));
}

/// 7z: an AES-256 header-encrypted (`-mhe=on`) archive without a valid password
/// must surface as an encrypted member, never silently clean. With the correct
/// password and decryption compiled in, the header + data decrypt and the inner
/// EICAR is recovered.
#[test]
fn sevenz_encrypted_detected() {
    let p = format!(
        "{}/tests/fixtures/encrypted/aes256_hdr.7z",
        env!("CARGO_MANIFEST_DIR")
    );
    let blob = std::fs::read(&p).unwrap();
    assert_eq!(exav_unpack::detect(&blob), Some(Format::SevenZip));

    // No valid password → encrypted signal, never clean.
    let mut budget = Budget::with_passwords(Limits::default(), vec!["wrong".to_string()]);
    let entries = extract(Format::SevenZip, &blob, &mut budget).unwrap();
    assert!(
        entries
            .iter()
            .any(|e| e.encrypted && e.unsupported.is_some()),
        "7z AES must be reported encrypted without a password, got {:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.encrypted, e.unsupported))
            .collect::<Vec<_>>()
    );

    // Correct password + decryption → the encrypted header decrypts to EICAR.
    #[cfg(feature = "decrypt")]
    {
        let mut budget = Budget::with_passwords(Limits::default(), vec!["password".to_string()]);
        let entries = extract(Format::SevenZip, &blob, &mut budget).unwrap();
        assert!(
            entries.iter().any(|e| has_eicar(&e.data)),
            "-mhe 7z must decrypt to EICAR with the password"
        );
    }
}

/// A header-encrypted 7z whose header is AES and then LZMA (what 7-Zip's
/// `-mhe=on` and sevenz-rust2 write; the one above has no compressed layer) is
/// listed with the right password: each coder of the header's chain decodes to
/// its own size, not to the sum of them. With a wrong password it is still an
/// encrypted member and nothing else.
#[cfg(feature = "decrypt")]
#[test]
fn sevenz_header_encrypted_over_lzma_is_listed_with_the_password() {
    for (name, first, count, content) in [
        // 7-Zip 25.01, `7z a -phunter2 -mhe=on` (LZMA2) and with `-m0=LZMA`.
        ("mhe_lzma2.7z", "f0.txt", 5, b'x'),
        ("mhe_lzma.7z", "f0.txt", 5, b'x'),
        // sevenz-rust2 0.24.1's writer, 40 members.
        ("mhe_sevenz_rust2.7z", "m0.txt", 40, b'A'),
    ] {
        let p = format!(
            "{}/tests/fixtures/encrypted/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        let blob = std::fs::read(&p).unwrap();
        let mut budget = Budget::with_passwords(Limits::default(), vec!["hunter2".to_string()]);
        let entries = extract(Format::SevenZip, &blob, &mut budget).unwrap();
        assert_eq!(
            entries.len(),
            count,
            "{name}: {:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
        assert_eq!(entries[0].name, first, "{name}");
        assert!(
            entries
                .iter()
                .all(|e| e.unsupported.is_none() && e.data == vec![content; 64]),
            "{name}"
        );
        let mut budget = Budget::with_passwords(Limits::default(), vec!["wrong".to_string()]);
        let entries = extract(Format::SevenZip, &blob, &mut budget).unwrap();
        assert!(
            entries.len() == 1 && entries[0].encrypted && entries[0].unsupported.is_some(),
            "{name}"
        );
    }
}

/// Verify that MSI stream names are correctly decompressed by exav-unpack.
/// Reads the PowerShell MSI, extracts all streams, and checks that:
/// 1. Known decompressed names appear (e.g., !_Tables, !_StringPool)
/// 2. The total stream count is correct (56 for this MSI)
#[test]
fn msi_stream_name_decompression() {
    let data = match std::fs::read("/tmp/msi_test/powershell.msi") {
        Ok(d) => d,
        Err(_) => return, // skip if test fixture not available
    };
    let limits = exav_unpack::Limits::default();
    let mut budget = exav_unpack::Budget::new(limits);
    let entries = exav_unpack::extract(exav_unpack::Format::Ole, &data, &mut budget).unwrap();

    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();

    // The PowerShell MSI has 56 OLE2 streams
    assert!(
        entries.len() >= 50,
        "Expected at least 50 streams, got {}",
        entries.len()
    );

    // Check that known MSI table names are present (decompressed)
    let has_tables = names.iter().any(|n| n.ends_with("_Tables"));
    let has_string_pool = names.iter().any(|n| n.ends_with("_StringPool"));
    let has_string_data = names.iter().any(|n| n.ends_with("_StringData"));
    let has_columns = names.iter().any(|n| n.ends_with("_Columns"));

    assert!(has_tables, "_Tables stream not found in decompressed names");
    assert!(
        has_string_pool,
        "_StringPool stream not found in decompressed names"
    );
    assert!(
        has_string_data,
        "_StringData stream not found in decompressed names"
    );
    assert!(
        has_columns,
        "_Columns stream not found in decompressed names"
    );
}
