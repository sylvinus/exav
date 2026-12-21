//! Without the `decrypt` feature, encrypted members are reported unsupported and
//! never decrypted (the cipher stack isn't compiled in): the same as when no
//! password is supplied, and never a silent clean. Compiled/run only in a
//! no-decrypt build: `cargo test -p exav-unpack --no-default-features --features zip`.
use exav_unpack::{Budget, Format, Limits, extract};

#[test]
fn encrypted_zip_is_unsupported_without_decrypt() {
    // Both WinZip-AES and legacy ZipCrypto members, with a password supplied,
    // which must be ignored, because there is no cipher stack to use it.
    for data in [
        &include_bytes!("../fixtures/encrypted/zip_aes256_store.zip")[..],
        &include_bytes!("../fixtures/encrypted/zip_zipcrypto_store.zip")[..],
    ] {
        let mut budget = Budget::with_passwords(Limits::default(), vec!["exavtest".into()]);
        let entries = extract(Format::Zip, &data, &mut budget).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.encrypted && e.unsupported.is_some()),
            "encrypted member must be reported unsupported (not decrypted) without the decrypt feature",
        );
        // And never handed back as decrypted plaintext.
        assert!(
            entries
                .iter()
                .all(|e| e.unsupported.is_some() || e.data.is_empty()),
            "no member should be decrypted without the decrypt feature",
        );
    }
}

/// A name written with `#` escapes is the same name: the `/Encrypt` entry of a
/// trailer, or of an object, is one as the parser reads it, not as its bytes
/// spell it.
#[cfg(feature = "pdf")]
#[test]
fn an_encrypt_entry_is_found_by_its_name_not_by_its_spelling() {
    let objects = b"%PDF-1.4\n1 0 obj\n<</Type/Catalog>>\nendobj\n\
        2 0 obj\n<</Filter/Standard/V 1/R 2/O(x)/U(y)/P -4>>\nendobj\n";
    for tail in [
        &b"trailer\n<</Root 1 0 R/Encr#79pt 2 0 R>>\n%%EOF\n"[..],
        &b"3 0 obj\n<</Type/XRef/Encr#79pt 2 0 R>>\nendobj\n%%EOF\n"[..],
    ] {
        let pdf = [&objects[..], tail].concat();
        let entries = extract(Format::Pdf, &pdf, &mut Budget::new(Limits::default())).unwrap();
        assert!(
            entries
                .iter()
                .any(|e| e.name == "pdf-encrypted" && e.unsupported.is_some()),
            "{:?}",
            entries.iter().map(|e| &e.name).collect::<Vec<_>>()
        );
    }
}
