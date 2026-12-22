//! ZIP members disguised so that ordinary tools decline to extract them, while
//! the platform that consumes the archive reads them happily. Both tricks below
//! came off live samples in a clamd differential run, where each cost a real
//! detection.
//!
//! Every case is asserted through [`extract`] and through a [`walk`] visitor
//! reading each member as it comes, the way the scanner does. The first fix for
//! the trailing-slash trick once landed in a second ZIP walker the scanner did
//! not use, and the sample still scanned clean; asserting on the walk the
//! scanner takes is what catches that.

use exav_unpack::{Budget, Entry, Format, Limits, Member, MemberMeta, extract, walk};

/// Bitwise CRC-32 (IEEE), so the fixtures carry real checksums without pulling a
/// dependency into the test.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Build a ZIP of STORED members: `(name, contents, general-purpose flags, crc)`.
/// The CRC is passed in rather than computed so a test can write a deliberately
/// wrong one (what a truly encrypted member looks like from outside).
fn zip_stored(members: &[(&str, &[u8], u16, u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data, flags, crc) in members {
        let off = out.len() as u32;
        let mut hdr = Vec::new();
        hdr.extend_from_slice(b"PK\x03\x04");
        hdr.extend_from_slice(&20u16.to_le_bytes()); // version needed
        hdr.extend_from_slice(&flags.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        hdr.extend_from_slice(&0u16.to_le_bytes()); // time
        hdr.extend_from_slice(&0u16.to_le_bytes()); // date
        hdr.extend_from_slice(&crc.to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(data.len() as u32).to_le_bytes());
        hdr.extend_from_slice(&(name.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // extra len
        hdr.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&flags.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&off.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let cd_off = out.len() as u32;
    let cd_len = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&(members.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_len.to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// Members [`extract`] yields.
fn buffered(blob: &[u8]) -> Vec<Entry> {
    let mut budget = Budget::new(Limits::default());
    extract(Format::Zip, &blob, &mut budget).expect("extract")
}

/// Members a [`walk`] visitor sees, as `(name, contents)`. A member with no
/// content (nothing decodable) comes back empty.
fn streamed(blob: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut budget = Budget::new(Limits::default());
    let mut seen: Vec<(String, Vec<u8>)> = Vec::new();
    let _ = walk::<()>(
        Format::Zip,
        &blob,
        &mut budget,
        &mut |meta: &MemberMeta, content: Option<Member<'_>>, _b: &mut Budget| {
            let buf = match content {
                None => Vec::new(),
                Some(Member::Bytes(d)) => d,
                Some(Member::Stream(r)) => {
                    let mut d = Vec::new();
                    let _ = r.read_to_end(&mut d);
                    d
                }
            };
            seen.push((meta.name.clone(), buf));
            None
        },
    );
    seen
}

const PAYLOAD: &[u8] = b"payload-that-must-be-scanned";

/// A member whose name ends in '/' but which carries content is content.
///
/// From a live JAR: `kingDavid/9.class/` held a real compressed Java class. The
/// JVM loads it by name; `unzip`, python's `extractall` and the `zip` crate all
/// call it a directory and discard it, so the malware inside was never scanned.
#[test]
fn slash_named_member_with_content_is_extracted() {
    let blob = zip_stored(&[("pkg/9.class/", PAYLOAD, 0, crc32(PAYLOAD))]);

    let b = buffered(&blob);
    assert!(
        b.iter().any(|e| e.data == PAYLOAD),
        "buffered walker dropped a slash-named member that carries content: {:?}",
        b.iter()
            .map(|e| (&e.name, e.data.len()))
            .collect::<Vec<_>>()
    );

    let s = streamed(&blob);
    assert!(
        s.iter().any(|(_, d)| d == PAYLOAD),
        "streaming walker dropped a slash-named member that carries content: {s:?}"
    );
}

/// The converse: a real directory entry carries nothing, so it must still be
/// skipped. Emitting an empty member for every folder would be noise, and would
/// spend the entry budget that real members need.
#[test]
fn genuine_directory_entry_is_still_skipped() {
    let blob = zip_stored(&[
        ("pkg/", b"", 0, 0),
        ("pkg/real.txt", PAYLOAD, 0, crc32(PAYLOAD)),
    ]);

    let b = buffered(&blob);
    assert_eq!(
        b.iter().filter(|e| !e.data.is_empty()).count(),
        1,
        "expected exactly the one member with content"
    );
    assert!(!b.iter().any(|e| e.name == "pkg/"), "emitted a bare folder");

    let s = streamed(&blob);
    assert_eq!(
        s.iter().filter(|(_, d)| !d.is_empty()).count(),
        1,
        "streaming walker: expected exactly the one member with content: {s:?}"
    );
}

/// Members a [`walk`] visitor sees under `budget`, as `(encrypted, reported,
/// contents)`.
fn visited(blob: &[u8], budget: &mut Budget) -> Vec<(bool, bool, Vec<u8>)> {
    let mut seen = Vec::new();
    walk::<()>(
        Format::Zip,
        &blob,
        budget,
        &mut |meta: &MemberMeta, content: Option<Member<'_>>, _b: &mut Budget| {
            let data = match content {
                None => Vec::new(),
                Some(Member::Bytes(d)) => d,
                Some(Member::Stream(r)) => {
                    let mut d = Vec::new();
                    let _ = r.read_to_end(&mut d);
                    d
                }
            };
            seen.push((meta.encrypted, meta.unsupported.is_some(), data));
            None
        },
    )
    .expect("walk");
    seen
}

/// A member flagged encrypted whose stored bytes match the CRC-32 of its own
/// header: the bytes are scanned as they are, and the member is still reported.
///
/// Android's ZIP reader ignores the bit, and APK packers set it on members that
/// are not encrypted.
#[test]
fn a_flagged_member_that_reads_as_cleartext_is_scanned_and_reported() {
    let blob = zip_stored(&[("classes.dex", PAYLOAD, 0x0001, crc32(PAYLOAD))]);
    // Without its central directory the member is found by its local header.
    let orphan = &blob[..30 + "classes.dex".len() + PAYLOAD.len()];

    for blob in [&blob[..], orphan] {
        let s = visited(blob, &mut Budget::new(Limits::default()));
        assert_eq!(s, [(true, true, PAYLOAD.to_vec())]);

        let b = buffered(blob);
        assert!(
            b.iter()
                .any(|e| e.data == PAYLOAD && e.encrypted && e.unsupported.is_some()),
            "{:?}",
            b.iter()
                .map(|e| (&e.name, e.encrypted, e.unsupported))
                .collect::<Vec<_>>()
        );
    }
}

/// The CRC test decodes no more than the object limit allows.
#[test]
fn the_cleartext_test_of_a_flagged_member_is_bounded() {
    let plain = vec![b'a'; 1 << 16];
    let mut enc = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut enc, &plain).unwrap();
    let packed = enc.finish().unwrap();
    let mut blob = zip_stored(&[("a", &packed, 0x0001, crc32(&plain))]);
    // Method 8, in the local header and the central one.
    let central = 30 + 1 + packed.len();
    blob[8] = 8;
    blob[central + 10] = 8;

    let mut limits = Limits::default();
    limits.max_buffer_bytes = 4096;
    let mut budget = Budget::new(limits);
    let mut seen = Vec::new();
    let _ = walk::<()>(
        Format::Zip,
        &blob.as_slice(),
        &mut budget,
        &mut |meta, content, _| {
            let data = match content {
                Some(Member::Bytes(d)) => d.len(),
                _ => 0,
            };
            seen.push((meta.unsupported.is_some(), data));
            None
        },
    );
    assert_eq!(seen, [(true, 0)]);
}

/// A ZIP of one stored member, `PAYLOAD` encrypted with the password `pw`, its
/// CRC-32 in a data descriptor and the password check byte taken from a DOS
/// time whose date (month 0) is not a real one.
#[cfg(feature = "decrypt")]
fn zip_zipcrypto() -> Vec<u8> {
    use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
    use std::io::Write;
    let mut w = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = FileOptions::default()
        .method(Method::Stored)
        .modified(0x5000, 0x6000)
        .zipcrypto(b"pw");
    w.start_file("a", options).unwrap();
    w.write_all(PAYLOAD).unwrap();
    w.finish().unwrap().into_inner()
}

/// Where the central header of a one-member ZIP starts.
#[cfg(feature = "decrypt")]
fn central_of(blob: &[u8]) -> usize {
    blob.windows(4).position(|w| w == b"PK\x01\x02").unwrap()
}

#[cfg(feature = "decrypt")]
fn with_password(blob: &[u8], password: &str) -> Vec<(bool, bool, Vec<u8>)> {
    let mut budget = Budget::with_passwords(Limits::default(), vec![password.to_string()]);
    visited(blob, &mut budget)
}

/// The check byte is the DOS time field's high byte, whether or not the date
/// beside it is a real one.
#[cfg(feature = "decrypt")]
#[test]
fn a_password_opens_a_member_whose_date_is_not_a_real_one() {
    let blob = zip_zipcrypto();
    assert_eq!(
        with_password(&blob, "pw"),
        [(true, false, PAYLOAD.to_vec())]
    );
}

/// A CRC-32 field that is not the plaintext's cannot confirm the password: what
/// it gives is scanned, and the member stays reported. When the field is that
/// of the stored bytes, those are scanned too.
#[cfg(feature = "decrypt")]
#[test]
fn a_supplied_password_s_plaintext_is_scanned_when_the_crc_is_wrong() {
    let clean = zip_zipcrypto();
    let stored = clean[31..31 + 12 + PAYLOAD.len()].to_vec();
    let crc_at = central_of(&clean) + 16;

    let mut wrong = clean.clone();
    wrong[crc_at..crc_at + 4].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        with_password(&wrong, "pw"),
        [(true, true, PAYLOAD.to_vec())]
    );
    assert_eq!(with_password(&wrong, "other"), [(true, true, Vec::new())]);

    let mut of_stored = clean;
    of_stored[crc_at..crc_at + 4].copy_from_slice(&crc32(&stored).to_le_bytes());
    assert_eq!(
        with_password(&of_stored, "pw"),
        [(true, true, PAYLOAD.to_vec()), (true, true, stored.clone())]
    );
    assert_eq!(with_password(&of_stored, "other"), [(true, true, stored)]);
}

/// Decrypting is not opening: a member whose method is not decoded after
/// decryption stays reported, its decrypted bytes scanned.
#[cfg(feature = "decrypt")]
#[test]
fn an_encrypted_member_of_a_method_not_decoded_stays_reported() {
    let mut blob = zip_zipcrypto();
    let central = central_of(&blob);
    // Method 14 (LZMA), in the local header and the central one.
    blob[8] = 14;
    blob[central + 10] = 14;
    assert_eq!(with_password(&blob, "pw"), [(true, true, PAYLOAD.to_vec())]);
}

/// Typing a ZIP that is not held in memory, then walking it without reading its
/// members, reads its start, directory and headers, not the members' bytes: a
/// listing over a network or browser reader must not fetch the whole archive.
#[test]
fn listing_a_zip_through_a_reader_skips_its_members() {
    use exav_unpack::source::BlockCache;
    use std::cell::Cell;
    use std::io::{Cursor, Read, Seek, SeekFrom};
    use std::rc::Rc;

    struct Counting(Cursor<Vec<u8>>, Rc<Cell<usize>>);
    impl Read for Counting {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(buf)?;
            self.1.set(self.1.get() + n);
            Ok(n)
        }
    }
    impl Seek for Counting {
        fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
            self.0.seek(to)
        }
    }

    let (one, two) = (vec![1u8; 1 << 20], vec![2u8; 1 << 20]);
    let blob = zip_stored(&[
        ("one.bin", &one, 0, crc32(&one)),
        ("two.bin", &two, 0, crc32(&two)),
    ]);
    let read = Rc::new(Cell::new(0));
    // Blocks of 64 KiB, so that the two 1 MiB members are not one block.
    let cache = BlockCache::with_sizes(
        Counting(Cursor::new(blob.clone()), read.clone()),
        64 * 1024,
        8 * 1024 * 1024,
    )
    .unwrap();
    assert_eq!(exav_unpack::detect(&cache), Some(Format::Zip));
    let mut names = Vec::new();
    let walked = walk(
        Format::Zip,
        &cache,
        &mut Budget::new(Limits::default()),
        &mut |meta, _, _| {
            names.push(meta.name.clone());
            None::<()>
        },
    );
    assert!(walked.is_ok(), "{walked:?}");
    assert_eq!(names, ["one.bin", "two.bin"]);
    assert!(
        read.get() < blob.len() / 2,
        "listing read {} of the archive's {} bytes",
        read.get(),
        blob.len()
    );
}

/// The guard must not swing the other way: a member whose contents do NOT match
/// the declared CRC is truly encrypted (or corrupt), and is still reported
/// rather than handed over as though it were cleartext.
#[test]
fn real_encryption_is_still_reported() {
    // Plausible ciphertext: bytes that are not the payload, with the CRC of the
    // plaintext: exactly what a real encrypted member looks like from outside.
    let cipher = b"\x9f\x2a\x71\xc3\x04\xde\x88\x10\x55\xab\xcd\xef\x01\x23\x45\x67";
    let blob = zip_stored(&[("secret.bin", cipher, 0x0001, crc32(PAYLOAD))]);

    let b = buffered(&blob);
    assert!(
        b.iter().any(|e| e.encrypted || e.unsupported.is_some()),
        "a truly encrypted member was not surfaced: {:?}",
        b.iter()
            .map(|e| (&e.name, e.encrypted, e.unsupported))
            .collect::<Vec<_>>()
    );
    assert!(
        !b.iter().any(|e| e.data == PAYLOAD),
        "ciphertext was handed over as though it had decoded"
    );

    let s = streamed(&blob);
    assert!(
        !s.iter().any(|(_, d)| d == PAYLOAD),
        "streaming walker handed over ciphertext as though it had decoded: {s:?}"
    );
}

/// One stored member as an APK packer writes its manifest: a compression
/// method no specification defines (a different one in each header) and a
/// compressed size shorter than the data, which runs for the uncompressed size.
/// With the central directory, or as a lone local header.
fn zip_bogus_method(data: &[u8], with_directory: bool) -> Vec<u8> {
    let name = b"AndroidManifest.xml";
    let short = (data.len() / 3) as u32;
    let header = |sig: &[u8], method: u16, central: bool| {
        let mut h = sig.to_vec();
        if central {
            h.extend_from_slice(&20u16.to_le_bytes());
        }
        h.extend_from_slice(&20u16.to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes()); // flags
        h.extend_from_slice(&method.to_le_bytes());
        h.extend_from_slice(&[0; 4]); // time, date
        h.extend_from_slice(&crc32(data).to_le_bytes());
        h.extend_from_slice(&short.to_le_bytes());
        h.extend_from_slice(&(data.len() as u32).to_le_bytes());
        h.extend_from_slice(&(name.len() as u16).to_le_bytes());
        h.extend_from_slice(&0u16.to_le_bytes());
        if central {
            h.extend_from_slice(&[0; 6]); // comment length, disk, internal attributes
            h.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            h.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        }
        h.extend_from_slice(name);
        h
    };
    let mut out = header(b"PK\x03\x04", 25411, false);
    out.extend_from_slice(data);
    if with_directory {
        let cd = out.len() as u32;
        let central = header(b"PK\x01\x02", 21425, true);
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out
}

/// A member with a made-up compression method is read as Android reads it:
/// stored, its uncompressed size long.
#[test]
fn an_undefined_compression_method_reads_as_android_reads_it() {
    let manifest: Vec<u8> = (0..900u32).map(|i| (i % 251) as u8).collect();
    for with_directory in [true, false] {
        let blob = zip_bogus_method(&manifest, with_directory);
        let b = buffered(&blob);
        let m = b
            .iter()
            .find(|e| e.name == "AndroidManifest.xml")
            .unwrap_or_else(|| panic!("{b:?}"));
        assert_eq!(m.unsupported, None, "directory: {with_directory}");
        assert_eq!(m.data, manifest, "directory: {with_directory}");
        let s = streamed(&blob);
        assert!(
            s.iter()
                .any(|(n, d)| n == "AndroidManifest.xml" && *d == manifest),
            "{with_directory}"
        );
    }
}
