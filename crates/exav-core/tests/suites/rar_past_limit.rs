//! Encrypted RAR archives and RAR5 links, past `--max-object-bytes`.
//!
//! An archive longer than the object limit is read where it lies, a decoder
//! at a time. Those with encrypted members or headers, and RAR5 links, used to
//! be held whole to be read, and so refused past the limit. The archives are
//! made longer than the limit by zeros after their end block; the RAR5 ones
//! with the EICAR test string are made by `scripts/build-rar5-past-limit-fixtures.sh`.

use exav_core::{ScanOptions, Scanner, Verdict, analyze};

/// The object limit the scans run under, and what the archives are padded to.
const LIMIT: u64 = 8 << 20;

fn fixture(dir: &str, name: &str) -> Vec<u8> {
    let p = format!(
        "{}/../exav-unpack/tests/fixtures/{dir}/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    exav_core::unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn verdict(arc: &[u8], passwords: &[&str]) -> Verdict {
    let mut long = arc.to_vec();
    long.resize(LIMIT as usize + 1, 0);
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = LIMIT;
    opts.passwords = passwords.iter().map(|p| p.to_string()).collect();
    analyze(&Scanner::builtin(), &long, &opts).verdict
}

fn found(v: &Verdict) -> bool {
    matches!(v, Verdict::Infected { signature, .. } if signature.to_ascii_uppercase().contains("EICAR"))
}

/// The test string in an encrypted member, or under encrypted headers, is
/// found with the default passwords.
#[test]
fn a_signature_in_an_encrypted_rar5_member_is_found_past_the_limit() {
    for name in [
        "eicar_enc",
        "eicar_enc_hp",
        "eicar_enc_stored",
        "eicar_enc_solid",
        "eicar_enc_solid_hp",
    ] {
        let v = verdict(&fixture("rar5", &format!("{name}.rar")), &[]);
        assert!(found(&v), "{name}: {v:?}");
    }
}

/// Nothing in the members: the archive is clean, not refused for being held
/// whole, nor reported as encrypted, nor as holding a link it cannot follow.
/// The links are file copies of a compressed member, one of a solid group
/// (read again from the start of its group) and one under a password, and a
/// hard link.
#[test]
fn clean_encrypted_archives_and_links_are_clean_past_the_limit() {
    for (dir, name) in [
        ("rar4", "enc_data.rar"),
        ("rar4", "enc_headers.rar"),
        ("rar5", "hardlink.rar"),
        ("rar5", "clean_copy.rar"),
        ("rar5", "clean_copy_solid.rar"),
        ("rar5", "clean_copy_enc.rar"),
    ] {
        let v = verdict(&fixture(dir, name), &[]);
        assert_eq!(v, Verdict::Clean, "{dir}/{name}");
    }
}

/// A password that is not among those tried is still asked for.
#[test]
fn an_encrypted_rar_archive_no_password_opens_is_not_clean_past_the_limit() {
    for (dir, name) in [
        ("rar4", "enc_headers_unknown.rar"),
        ("rar5", "enc_headers_unknown.rar"),
        ("rar5", "enc_stored_unknown.rar"),
    ] {
        let arc = fixture(dir, name);
        let v = verdict(&arc, &[]);
        assert!(
            matches!(v, Verdict::PasswordProtected { .. }),
            "{dir}/{name}: {v:?}"
        );
        assert_eq!(verdict(&arc, &["secret"]), Verdict::Clean, "{dir}/{name}");
    }
}
