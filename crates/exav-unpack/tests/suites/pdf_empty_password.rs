//! Encrypted PDFs that use the EMPTY user password (the overwhelming majority of
//! "encrypted" malicious PDFs: they encrypt only to obstruct scanners, and open
//! with no prompt) must be transparently decrypted and scanned, across every
//! standard-security revision: R3/R4 (RC4) and R6 (AES-256). No password supplied.
use exav_unpack::{Budget, Format, Limits, extract};

fn recovers_eicar(fixture: &str) -> bool {
    let p = format!(
        "{}/tests/fixtures/pdf/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let blob = exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    let mut b = Budget::new(Limits::default());
    let entries = extract(Format::Pdf, &blob, &mut b).unwrap();
    entries
        .iter()
        .any(|e| e.data.windows(5).any(|w| w == b"EICAR"))
}

#[test]
fn empty_password_rc4_r3() {
    assert!(
        recovers_eicar("empty_rc4_r3.pdf"),
        "RC4 R3 empty-password PDF must decrypt"
    );
}

#[test]
fn empty_password_rc4_r4() {
    assert!(
        recovers_eicar("empty_rc4_r4.pdf"),
        "RC4 R4 empty-password PDF must decrypt"
    );
}

/// `empty_rc4_r4.pdf` with the handler's name overwritten, a stray `}` in its
/// `/U` and a `)` after `trailer`.
fn damaged_rc4_r4() -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/pdf/empty_rc4_r4.pdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut blob = exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    for (from, to) in [
        (
            &b"/Filter /Standard"[..],
            &b"/Filter /\0\0\0\0\0\0\x80\0"[..],
        ),
        (b"cc94e84b30", b"cc94e8}4b30"),
        (b"trailer <<", b"trailer) <<"),
    ] {
        let at = blob.windows(from.len()).position(|w| w == from).unwrap();
        blob.splice(at..at + from.len(), to.iter().copied());
    }
    blob
}

/// A handler name that does not read `Standard` leaves the standard handler to
/// try: the `/U` check says whether the key is right.
#[test]
fn a_damaged_handler_name_still_opens_with_the_right_key() {
    let read = |blob: &Vec<u8>| extract(Format::Pdf, blob, &mut Budget::new(Limits::default()));
    let mut blob = damaged_rc4_r4();
    let entries = read(&blob).unwrap();
    assert!(holds(&entries, b"EICAR"));

    let at = blob.windows(5).position(|w| w == b"/U <6").unwrap();
    blob[at + 4] = b'7';
    let entries = read(&blob).unwrap();
    assert!(!holds(&entries, b"EICAR"));
    assert!(entries.iter().any(|e| e.name == "pdf-encrypted"));
}

/// Written by qpdf with its default permissions, `/P -4`. Bit 12 of `/P` was
/// read as `/EncryptMetadata false`, which changes the key, so the empty
/// password never matched and the file came out `PASSWORD-PROTECTED`.
#[test]
fn empty_password_aesv2_r4() {
    assert!(
        recovers_eicar("empty_aesv2_r4.pdf"),
        "AES-128 R4 empty-password PDF must decrypt"
    );
}

#[test]
fn empty_password_aesv3_r6() {
    assert!(
        recovers_eicar("empty_aesv3_r6.pdf"),
        "AES-256 R6 empty-password PDF must decrypt"
    );
}

/// AES (R4 AES-128, R6 AES-256), from qpdf 12.2: `qpdf --encrypt "" "" 128
/// --use-aes=y` and `256`, the EICAR content stream deflated. The 16-byte IV
/// at the front of each encrypted stream is not data; kept, the stream does
/// not inflate.
#[test]
fn a_deflated_stream_decrypts_and_inflates_under_aes() {
    for f in ["eicar_qpdf_aesv2_r4.pdf", "eicar_qpdf_aesv3_r6.pdf"] {
        assert!(recovers_eicar(f), "{f}");
    }
}

/// The strings of an AES-encrypted PDF carry the IV in front of their
/// ciphertext too: an OpenAction's script and a link's URI come out as they
/// were written, nothing before them. qpdf 12.2, `--encrypt "" "" 128
/// --use-aes=y` and `256`.
#[test]
fn aes_encrypted_script_and_uri_strings_come_out_exact() {
    for f in ["qpdf_actions_aes128.pdf", "qpdf_actions_aes256.pdf"] {
        let p = format!("{}/tests/fixtures/pdf/{f}", env!("CARGO_MANIFEST_DIR"));
        let blob = std::fs::read(&p).unwrap();
        let entries = extract(Format::Pdf, &blob, &mut Budget::new(Limits::default())).unwrap();
        let get = |name: &str| {
            entries
                .iter()
                .find(|e| e.name == name)
                .map(|e| String::from_utf8_lossy(&e.data).into_owned())
                .unwrap_or_else(|| panic!("{f}: no {name}"))
        };
        assert_eq!(
            get("pdf-javascript"),
            "app.alert('exav-js-marker');\n",
            "{f}"
        );
        assert_eq!(get("pdf-uris"), "http://exav.invalid/landing\n", "{f}");
    }
}

/// RC4 with a 40-bit key (R2), the content stream in object `4 1`: its key is
/// the file key, the object number and the generation hashed, cut to 10
/// bytes. Encrypted per ISO 32000-1 7.6.3 by hand, as no writer keeps a
/// non-zero generation, and checked with `qpdf --decrypt`.
#[test]
fn rc4_40_decrypts_with_the_object_and_generation_key() {
    assert!(recovers_eicar("eicar_rc4_r2_gen1.pdf"));
}

fn members(fixture: &str) -> Vec<exav_unpack::Entry> {
    let p = format!(
        "{}/tests/fixtures/pdf/{fixture}",
        env!("CARGO_MANIFEST_DIR")
    );
    let blob = std::fs::read(&p).unwrap_or_else(|e| panic!("read {p}: {e}"));
    extract(Format::Pdf, &blob, &mut Budget::new(Limits::default())).unwrap()
}

fn holds(entries: &[exav_unpack::Entry], text: &[u8]) -> bool {
    entries
        .iter()
        .any(|e| e.data.windows(text.len()).any(|w| w == text))
}

/// A page, a metadata stream and a script, written by hand, then
/// `qpdf --object-streams=generate --encrypt "" "" 128 --use-aes=y --`
/// (qpdf 12.2). The cross-reference stream is not encrypted: decrypted
/// anyway it did not inflate, and said so.
#[test]
fn the_cross_reference_stream_of_an_encrypted_pdf_is_read_as_it_is() {
    let entries = members("qpdf_xref_stream_aes128.pdf");
    assert!(holds(&entries, b"PAGE-MARKER-ONE"));
    assert!(holds(&entries, b"META-MARKER-XMP-DATA"));
    assert!(
        entries.iter().all(|e| e.unsupported.is_none()),
        "{:?}",
        entries
            .iter()
            .map(|e| (&e.name, e.unsupported))
            .collect::<Vec<_>>()
    );
}

/// The same file written by `qpdf --encrypt "" "" 128 --use-aes=y
/// --cleartext-metadata --` (no object streams): `/EncryptMetadata false`, the
/// metadata stream is not encrypted and was decrypted into noise.
#[test]
fn metadata_is_read_as_it_is_when_the_document_leaves_it_clear() {
    let entries = members("qpdf_cleartext_metadata_aes128.pdf");
    assert!(holds(&entries, b"META-MARKER-XMP-DATA"));
    assert!(holds(&entries, b"PAGE-MARKER-ONE"));
}

/// The AES-128 file of `qpdf --encrypt "" "" 128 --use-aes=y --` with its
/// `/StmF` changed to `/Identity` and the page's `/Filter` to `[/Crypt
/// /FlateDecode]` with `/DecodeParms [<</Name /StdCF>> null]`: only that
/// stream is encrypted, by the filter it names.
#[test]
fn a_stream_with_a_crypt_filter_is_decrypted_by_the_filter_it_names() {
    let entries = members("qpdf_named_crypt_filter_aes128.pdf");
    assert!(holds(&entries, b"PAGE-MARKER-ONE"));
}

/// A truncated/corrupt FlateDecode stream must still yield the bytes inflated
/// before the error: a payload in the recoverable prefix must not be discarded.
#[test]
fn truncated_flate_stream_is_salvaged() {
    assert!(
        recovers_eicar("truncated_flate.pdf"),
        "EICAR in the recoverable prefix of a truncated FlateDecode stream must be found"
    );
}

/// `qpdf --encrypt "pass word" owner 256 --` (qpdf 12.2, revision 6, the user
/// password's bytes as written) of the script file of `qpdf_actions_aes256.pdf`.
/// ISO 32000-2 prepares the password with SASLprep, which maps a no-break
/// space to a space: the password typed that way opens the file, after the
/// bytes as they are did not.
#[test]
fn a_password_is_tried_prepared_with_saslprep() {
    let p = format!(
        "{}/tests/fixtures/pdf/qpdf_user_password_with_a_space_aes256.pdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let blob = std::fs::read(&p).unwrap();
    let read = |password: &str| {
        let mut budget = Budget::with_passwords(Limits::default(), vec![password.to_string()]);
        extract(Format::Pdf, &blob, &mut budget).unwrap()
    };
    for password in ["pass word", "pass\u{a0}word"] {
        let entries = read(password);
        assert!(holds(&entries, b"exav-js-marker"), "{password:?}");
    }
    assert!(!holds(&read("pass-word"), b"exav-js-marker"));
}
