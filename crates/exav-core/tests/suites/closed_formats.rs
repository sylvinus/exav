//! What exav recognises and cannot read is said: encrypted content is
//! PASSWORD-PROTECTED, a format with no reader UNSCANNABLE. Never OK.

use std::io::{Cursor, Write};

use exav_core::{ScanOptions, Scanner, analyze};

fn tag(data: &[u8]) -> &'static str {
    analyze(&Scanner::builtin(), data, &ScanOptions::default())
        .verdict
        .status_tag()
}

/// `parts` (offset and bytes) in `len` bytes of zeros.
fn image(len: usize, parts: &[(usize, &[u8])]) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for &(at, bytes) in parts {
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    out
}

/// `gpg -c --armor` of one line.
const PGP_SYMMETRIC: &str = "-----BEGIN PGP MESSAGE-----\n\n\
    jA0ECQMKeh4x1RYA91r/0kYBweEv/vBQEQSYGu1oU8vrUh75Zd3/VidQMghu3nce\n\
    jijaSfQ800pEPQ/ZNaJ0Qr5Cmq0ShgNeJDcoTqY+RnjqjW3TCEHW\n=LW2Z\n\
    -----END PGP MESSAGE-----\n";

/// The start of `gpg -e` for an ECDH key: the session key packet, then the
/// header of the encrypted data.
fn pgp_public_key() -> Vec<u8> {
    let mut out = vec![0x84, 0x5e, 0x03];
    out.extend([7; 8]);
    out.push(18);
    out.resize(2 + 0x5e, 0);
    out.extend([0xd2, 4, 1, 2, 3, 4]);
    out
}

/// A rights-managed OOXML document: the package beside its data spaces, with
/// no `EncryptionInfo`.
fn rights_managed() -> Vec<u8> {
    let mut file = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    file.create_storage("/\u{6}DataSpaces").unwrap();
    for name in ["/\u{6}DataSpaces/Version", "/EncryptedPackage"] {
        file.create_stream(name)
            .unwrap()
            .write_all(&[0x5a; 200])
            .unwrap();
    }
    file.flush().unwrap();
    file.into_inner().into_inner()
}

#[test]
fn encrypted_content_is_password_protected() {
    let enveloped: &[u8] = include_bytes!("../../../exav-unpack/tests/fixtures/p7m/enveloped.p7m");
    let auth: &[u8] = include_bytes!("../../../exav-unpack/tests/fixtures/p7m/auth-enveloped.p7m");
    for (what, data) in [
        ("S/MIME enveloped", enveloped.to_vec()),
        ("S/MIME authenticated enveloped", auth.to_vec()),
        ("PGP, armored", PGP_SYMMETRIC.as_bytes().to_vec()),
        ("PGP, binary", pgp_public_key()),
        (
            "rpmsg",
            image(
                512,
                &[(0, &[0x76, 0xE8, 0x04, 0x60, 0xC4, 0x11, 0xE3, 0x86])],
            ),
        ),
        ("LUKS", image(4096, &[(0, b"LUKS\xba\xbe\0\x02")])),
        (
            "BitLocker",
            image(4096, &[(3, b"-FVE-FS-"), (510, &[0x55, 0xAA])]),
        ),
        (
            "Apple Encrypted Archive",
            image(64, &[(0, b"AEA1\x01\0\0\0")]),
        ),
        ("rights-managed Office", rights_managed()),
    ] {
        assert_eq!(tag(&data), "PASSWORD-PROTECTED", "{what}");
    }
    // Text that only names a message is a text.
    assert_eq!(
        tag(b"-----BEGIN PGP MESSAGE-----\nis how one starts.\n"),
        "OK"
    );
}

#[test]
fn a_format_with_no_reader_is_unscannable() {
    for (what, data) in [
        (
            "signed PGP",
            b"-----BEGIN PGP MESSAGE-----\n\nowEB3gEh/pANAwAK\n".to_vec(),
        ),
        ("UHARC", image(64, &[(0, b"UHA\x06")])),
        ("FreeArc", image(64, &[(0, b"ArC\x01")])),
        ("lzop", image(64, &[(0, b"\x89LZO\x00\r\n\x1a\n")])),
        ("Apple Archive", image(64, &[(0, b"AA01\x20\0TYP1")])),
        ("E01", image(64, &[(0, b"EVF\x09\r\n\xff\x00")])),
        (
            "XFS",
            image(4096, &[(0, b"XFSB\0\0\x10\0"), (102, &[2, 0])]),
        ),
        ("btrfs", image(0x11000, &[(0x10040, b"_BHRfS_M")])),
        (
            "LVM2",
            image(4096, &[(512, b"LABELONE"), (536, b"LVM2 001")]),
        ),
    ] {
        assert_eq!(tag(&data), "UNSCANNABLE", "{what}");
    }
}

/// An ELF program of one segment of `image` bytes, with `after` appended.
fn elf(after: &[u8]) -> Vec<u8> {
    let mut f = vec![0u8; 4096];
    f[..6].copy_from_slice(b"\x7fELF\x02\x01");
    f[32..40].copy_from_slice(&64u64.to_le_bytes());
    f[54..56].copy_from_slice(&56u16.to_le_bytes());
    f[56..58].copy_from_slice(&1u16.to_le_bytes());
    f[58..60].copy_from_slice(&64u16.to_le_bytes());
    f[64..68].copy_from_slice(&1u32.to_le_bytes());
    f[96..104].copy_from_slice(&4096u64.to_le_bytes());
    f.extend_from_slice(after);
    f
}

/// Files a program carries: the archive and the cookie PyInstaller appends.
fn pyinstaller(content: &[u8]) -> Vec<u8> {
    let toc = [0u8; 32];
    let mut after = [content, &toc].concat();
    let len = after.len() + 88;
    after.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    for word in [len, content.len(), toc.len(), 313] {
        after.extend_from_slice(&(word as u32).to_be_bytes());
    }
    after.resize(len, 0);
    elf(&after)
}

/// [`dotnet`] with an image of 5 MiB that keeps the marker at `at`.
fn large_dotnet(at: usize) -> Vec<u8> {
    const IMAGE: usize = 5 << 20;
    let small = dotnet(IMAGE as u64);
    let mut f = small[..4096].to_vec();
    f[96..104].copy_from_slice(&(IMAGE as u64).to_le_bytes());
    let marker = f[1000..1040].to_vec();
    f[1000..1040].fill(0);
    f.resize(IMAGE, 0);
    f[at..at + 40].copy_from_slice(&marker);
    f.extend_from_slice(&small[4096..]);
    f
}

/// A .NET host with the marker giving `offset`, then a manifest at its end.
fn dotnet(offset: u64) -> Vec<u8> {
    const SIGNATURE: [u8; 32] = [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0,
        0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3,
        0x6a, 0xae,
    ];
    let mut manifest = Vec::new();
    for word in [6u32, 0, 1] {
        manifest.extend_from_slice(&word.to_le_bytes());
    }
    let mut f = elf(&manifest);
    f[1000..1008].copy_from_slice(&offset.to_le_bytes());
    f[1008..1040].copy_from_slice(&SIGNATURE);
    f.extend([0; 64]);
    f
}

#[test]
fn a_program_that_carries_files_is_said_and_still_scanned() {
    assert_eq!(tag(&pyinstaller(b"compressed data")), "UNSCANNABLE");
    // A PE with a ZIP after its image, which the carving of any program finds,
    // then a cookie.
    let mut carrier = exav_core::unpack::read_fixture(&format!(
        "{}/tests/fixtures/pe_overlay_zip.bin",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    carrier.extend_from_slice(b"MEI\x0c\x0b\x0a\x0b\x0e");
    for word in [88u32, 0, 0, 313] {
        carrier.extend_from_slice(&word.to_be_bytes());
    }
    carrier.extend([0; 64]);
    assert_eq!(tag(&carrier), "FOUND");
    assert_eq!(tag(&dotnet(4096)), "UNSCANNABLE");
    // The host of a program that is not a bundle.
    assert_eq!(tag(&dotnet(0)), "OK");
    // The marker across the end of the start that detection holds (4 MiB and
    // 1 KiB), one byte of it on either side, and past it.
    let head = (4 << 20) + 1024;
    for at in [head - 39, head - 1, head + 4096] {
        assert_eq!(tag(&large_dotnet(at)), "UNSCANNABLE", "{at}");
    }
}
