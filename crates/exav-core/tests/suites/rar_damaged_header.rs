//! A RAR whose block header does not parse, or fails its CRC, is reported
//! damaged.
//!
//! Where the next block starts is not known past a header the reader cannot
//! parse, so the walk ends there. It used to end without a word, and a marker
//! followed by zeros scanned clean. An archive cut by its end is another
//! matter: what is missing is absent, not hidden, and a clean prefix is OK.
//!
//! The archives are laid out by hand (the stored members, and the end block
//! the walk stops at); the CRC of each header is made right.

use exav_core::{ScanOptions, Scanner, Verdict, analyze};

const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

fn vint(mut x: u64) -> Vec<u8> {
    let mut o = Vec::new();
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            o.push(b);
            return o;
        }
        o.push(b | 0x80);
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

/// A RAR4 block: the CRC-16 of its header, which `head` is from its type byte
/// on.
fn block4(head: Vec<u8>) -> Vec<u8> {
    let crc = (crc32(&head) & 0xffff) as u16;
    [crc.to_le_bytes().to_vec(), head].concat()
}

/// A RAR4 archive of one stored file, without its end block.
pub(super) fn rar4_open(name: &[u8], payload: &[u8]) -> Vec<u8> {
    rar4_open_with(name, payload, 0x30)
}

/// [`rar4_open`] with the file stored by `method`: 0x30 is stored, 0x33 a
/// compressed member (64 KiB dictionary, which the reader raises to its
/// 256 KiB window) whose `payload` is not decoded here.
fn rar4_open_with(name: &[u8], payload: &[u8], method: u8) -> Vec<u8> {
    let mut v = RAR4.to_vec();
    // The archive header, then the file's: PACK_SIZE doubles as the block's
    // ADD_SIZE.
    v.extend(block4(vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
    let mut fields = Vec::new();
    fields.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    fields.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    fields.push(0); // host OS
    fields.extend_from_slice(&[0; 8]); // CRC, time
    // Version to unpack with (2.9 for the compressed ones), method.
    fields.extend_from_slice(&[if method == 0x30 { 20 } else { 29 }, method]);
    fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
    fields.extend_from_slice(&[0; 4]); // attributes
    fields.extend_from_slice(name);
    let mut file = vec![0x74, 0x00, 0x80];
    file.extend_from_slice(&((7 + fields.len()) as u16).to_le_bytes());
    file.extend(fields);
    v.extend(block4(file));
    v.extend_from_slice(payload);
    v
}

pub(super) fn rar4_end() -> Vec<u8> {
    block4(vec![0x7b, 0x00, 0x40, 7, 0])
}

/// A RAR5 block: the CRC-32 of its header, the size of the header and the
/// header.
fn block5(content: Vec<u8>) -> Vec<u8> {
    let sized = [vint(content.len() as u64), content].concat();
    [crc32(&sized).to_le_bytes().to_vec(), sized].concat()
}

/// A RAR5 file header of one stored file, whose `fields` come after its sizes.
fn file5(name: &[u8], payload: &[u8], fields: Option<Vec<u8>>) -> Vec<u8> {
    let mut c = [2, 0x02, payload.len() as u64].map(vint).concat();
    c.extend(fields.unwrap_or_else(|| {
        // File flags, unpacked size, attributes, stored, host OS, name.
        let mut f = [0, payload.len() as u64, 0, 0, 0, name.len() as u64]
            .map(vint)
            .concat();
        f.extend_from_slice(name);
        f
    }));
    [block5(c), payload.to_vec()].concat()
}

/// A RAR5 archive of one stored file, without its end block.
pub(super) fn rar5_open(name: &[u8], payload: &[u8]) -> Vec<u8> {
    let main = block5([1, 0, 0].map(vint).concat());
    [RAR5.to_vec(), main, file5(name, payload, None)].concat()
}

pub(super) fn rar5_end() -> Vec<u8> {
    block5([5, 0, 0].map(vint).concat())
}

fn verdict(data: &[u8]) -> Verdict {
    analyze(&Scanner::builtin(), data, &ScanOptions::default()).verdict
}

/// The reason of an `Unscannable` verdict, naming the damage.
fn damage(data: &[u8]) -> Option<String> {
    match verdict(data) {
        Verdict::Unscannable { reason } => Some(reason),
        _ => None,
    }
}

const BODY: &[u8] = b"nothing to see here, a plain stored file";

/// The archives themselves are clean: what follows is damage, not the format.
#[test]
fn the_archives_built_here_are_clean() {
    for arc in [
        [rar4_open(b"a.txt", BODY), rar4_end()].concat(),
        // Without its end block, ended by the end of the archive.
        rar4_open(b"a.txt", BODY),
        [rar5_open(b"a.txt", BODY), rar5_end()].concat(),
        rar5_open(b"a.txt", BODY),
    ] {
        assert_eq!(verdict(&arc), Verdict::Clean);
    }
}

#[test]
fn a_marker_followed_by_zeros_is_not_ok() {
    for marker in [RAR4, RAR5] {
        let arc = [marker.to_vec(), vec![0; 64 << 10]].concat();
        let why = damage(&arc).unwrap_or_else(|| panic!("{:?}", verdict(&arc)));
        assert!(why.contains("does not parse"), "{why}");
    }
}

/// Members before the damage are read, and the bytes after it are not: the
/// report says so, and an end block before them ends the walk as it did.
#[test]
fn damage_after_a_member_is_not_ok_and_an_end_block_before_it_is() {
    for (open, end) in [
        (rar4_open(b"a.txt", BODY), rar4_end()),
        (rar5_open(b"a.txt", BODY), rar5_end()),
    ] {
        let after = [open.clone(), vec![0; 64]].concat();
        let why = damage(&after).unwrap_or_else(|| panic!("{:?}", verdict(&after)));
        assert!(why.contains("does not parse"), "{why}");
        let ended = [open, end, vec![0; 64]].concat();
        assert_eq!(verdict(&ended), Verdict::Clean);
    }
}

/// A RAR5 header over the largest the format has is no header, whatever the
/// archive's size.
#[test]
fn a_rar5_header_over_the_largest_is_not_ok() {
    let arc = [rar5_open(b"a.txt", BODY), [0; 4].to_vec(), vint(5 << 20)].concat();
    let why = damage(&arc).unwrap_or_else(|| panic!("{:?}", verdict(&arc)));
    assert!(why.contains("does not parse"), "{why}");
}

/// A file header whose fields are no integers: the walk can go on to the
/// next block, and says the member was not read.
#[test]
fn a_rar5_file_header_whose_fields_do_not_parse_is_not_ok() {
    let main = block5([1, 0, 0].map(vint).concat());
    let file = file5(b"a.txt", BODY, Some(vec![0x80; 12]));
    let arc = [RAR5.to_vec(), main, file, rar5_end()].concat();
    let why = damage(&arc).unwrap_or_else(|| panic!("{:?}", verdict(&arc)));
    assert!(why.contains("file header does not parse"), "{why}");
}

/// What the archive's end cuts is absent, not hidden: nothing is reported.
#[test]
fn an_archive_cut_by_its_end_is_still_ok() {
    for arc in [
        rar4_open(b"a.txt", BODY),
        [rar4_open(b"a.txt", BODY), rar4_end()[..3].to_vec()].concat(),
        rar5_open(b"a.txt", BODY),
        [rar5_open(b"a.txt", BODY), rar5_end()[..3].to_vec()].concat(),
        // A header that says it is longer than the archive.
        [
            rar5_open(b"a.txt", BODY),
            vec![0; 4],
            vint(1000),
            vec![2, 0],
        ]
        .concat(),
    ] {
        assert_eq!(verdict(&arc), Verdict::Clean, "{} bytes", arc.len());
    }
}

/// A stored member the archive ends inside is cut, not over a limit: the
/// bytes present are scanned, and the rest is absent.
#[test]
fn a_stored_member_cut_by_the_end_of_the_archive_is_scanned() {
    let eicar = exav_core::unpack::eicar();
    let payload = [BODY, eicar, BODY].concat();
    for (label, whole) in [
        ("rar4", rar4_open(b"a.txt", &payload)),
        ("rar5", rar5_open(b"a.txt", &payload)),
    ] {
        let data_at = whole.len() - payload.len();
        // Cut before, inside and after the EICAR string.
        for (kept, want_found) in [
            (BODY.len() / 2, false),
            (BODY.len() + eicar.len() / 2, false),
            (BODY.len() + eicar.len() + 5, true),
        ] {
            let v = verdict(&whole[..data_at + kept]);
            if want_found {
                assert!(
                    matches!(&v, Verdict::Infected { signature, .. }
                        if signature.to_ascii_uppercase().contains("EICAR")),
                    "{label}, {kept} kept: {v:?}"
                );
            } else {
                assert_eq!(v, Verdict::Clean, "{label}, {kept} kept");
            }
        }
    }
}

/// A RAR5 archive of one member whose header declares `declared` bytes of
/// data, with `comp_info` as its compression information.
fn rar5_declaring(payload: &[u8], declared: u64, comp_info: u64) -> Vec<u8> {
    let main = block5([1, 0, 0].map(vint).concat());
    let name = b"a.bin";
    let mut c = [2, 0x02, declared].map(vint).concat();
    c.extend(
        [0, payload.len() as u64, 0, comp_info, 0, name.len() as u64]
            .map(vint)
            .concat(),
    );
    c.extend_from_slice(name);
    [RAR5.to_vec(), main, block5(c), payload.to_vec()].concat()
}

/// A member whose data is declared to run to the top of the address space is
/// cut by the end of the archive: the bytes present are scanned, on every
/// width of `usize`, and nothing follows them to hide. A compressed member
/// whose data does not decode is reported as any other.
#[test]
fn a_member_declared_to_end_at_the_top_of_the_address_space_is_scanned() {
    let top = |payload: &[u8], comp_info: u64| {
        // The size is written in a varying number of bytes, which moves where
        // the data starts: settled in a few rounds.
        let mut declared = 0u64;
        for _ in 0..4 {
            let arc = rar5_declaring(payload, declared, comp_info);
            declared = (usize::MAX - 1 - (arc.len() - payload.len())) as u64;
        }
        rar5_declaring(payload, declared, comp_info)
    };
    let eicar = exav_core::unpack::eicar();
    let v = verdict(&top(&[BODY, eicar].concat(), 0));
    assert!(matches!(v, Verdict::Infected { .. }), "{v:?}");
    assert_eq!(verdict(&top(BODY, 0)), Verdict::Clean);
    // Method 3, which a decoder reads the run of members of.
    let why = damage(&top(BODY, 3 << 7)).expect("a member that does not decode");
    assert!(why.contains("member decode error"), "{why}");
}

/// The archive's links are resolved by the reader that holds the archive
/// whole, which reports damage as the walk of a source does.
#[test]
fn damage_after_the_members_of_an_archive_with_a_link_is_not_ok() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../exav-unpack/tests/fixtures/rar5/hardlink.rar"
    );
    let arc = exav_core::unpack::read_fixture(path).unwrap();
    assert_eq!(verdict(&arc), Verdict::Clean);
    // The archive is a main header, two files (the second a link to the
    // first) and, at 166, an end block: its size, then its type.
    let end = 166;
    assert_eq!(arc[end + 4..end + 6], [3, 5]);
    let damaged = [arc[..end].to_vec(), vec![0; 64]].concat();
    let why = damage(&damaged).unwrap_or_else(|| panic!("{:?}", verdict(&damaged)));
    assert!(why.contains("does not parse"), "{why}");
}

fn fixture(rel: &str) -> Vec<u8> {
    let path = format!(
        "{}/../exav-unpack/tests/fixtures/{rel}",
        env!("CARGO_MANIFEST_DIR")
    );
    exav_core::unpack::read_fixture(&path).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// A RAR5 header whose CRC-32 does not match is read as it stands, and the
/// scan says so: a changed field can drop a member with nothing else to tell
/// of it. What is read after it is scanned all the same.
#[test]
fn a_rar5_header_that_fails_its_crc_is_not_ok() {
    let main = block5([1, 0, 0].map(vint).concat());
    let plain = [rar5_open(b"a.txt", BODY), rar5_end()].concat();
    assert_eq!(verdict(&plain), Verdict::Clean);
    // The type of the file header, after its CRC and size, made a service
    // block's: no member is read from it.
    let mut changed = plain.clone();
    changed[RAR5.len() + main.len() + 5] ^= 1;
    let why = damage(&changed).unwrap_or_else(|| panic!("{:?}", verdict(&changed)));
    assert!(why.contains("fails its CRC-32"), "{why}");
    // The main header of an archive whose member is found only once it is
    // decrypted: the member is read and found all the same.
    let mut eicar = fixture("rar5/eicar_enc.rar");
    assert!(matches!(verdict(&eicar), Verdict::Infected { .. }));
    eicar[RAR5.len()] ^= 1;
    assert!(
        matches!(verdict(&eicar), Verdict::Infected { .. }),
        "{:?}",
        verdict(&eicar)
    );
}

/// A RAR4 header whose CRC-16 does not match is read as it stands, and the
/// scan says so: a changed field can drop a member with nothing else to tell
/// of it.
#[test]
fn a_rar4_header_that_fails_its_crc_is_not_ok() {
    let plain = [rar4_open(b"a.txt", BODY), rar4_end()].concat();
    assert_eq!(verdict(&plain), Verdict::Clean);
    // The type of the file header, after its CRC, made a comment's: no member
    // is read from it.
    let mut changed = plain.clone();
    changed[RAR4.len() + 13 + 2] ^= 1;
    let why = damage(&changed).unwrap_or_else(|| panic!("{:?}", verdict(&changed)));
    assert!(why.contains("fails its CRC-16"), "{why}");
}

/// A bound a reader noted on a member (here a dictionary over the object
/// limit) is not lost to the stop at a header that fails its CRC afterwards.
/// At the start of a file the damage is what is reported; for an archive
/// carved out of a file the host drops the damage of a candidate, so the
/// bound is all that is left to say what was not read.
#[test]
fn a_limit_noted_on_a_member_survives_a_bad_header_crc_in_a_carved_archive() {
    let mut end = rar4_end();
    end[0] ^= 1;
    let over = [rar4_open_with(b"a.bin", &[0x55; 64], 0x33), end.clone()].concat();
    let stored = [rar4_open(b"a.txt", BODY), end].concat();
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 4096;
    let verdict = |data: &[u8]| analyze(&Scanner::builtin(), data, &opts).verdict;
    let carried = |arc: &[u8]| [[0, 0, 3, 8, 0, 0x20].as_slice(), arc].concat();

    match verdict(&over) {
        Verdict::Unscannable { reason } => assert!(reason.contains("fails its CRC-16"), "{reason}"),
        other => panic!("at the start: {other:?}"),
    }
    match verdict(&carried(&over)) {
        Verdict::LimitsExceeded { reason } => {
            assert!(
                reason.contains("dictionary is over the buffer limit"),
                "{reason}"
            )
        }
        other => panic!("carved: {other:?}"),
    }
    // The damage of a carved candidate is still not reported.
    assert_eq!(verdict(&carried(&stored)), Verdict::Clean);
}

/// A compressed member the archive ends inside is scanned as far as it
/// decodes, and the rest is absent, not hidden: OK, as a gzip cut short is.
/// RAR4 and RAR5, in the clear and under a password the headers confirm. A
/// RAR4 member whose password nothing confirms before its CRC is one no
/// password opens.
#[test]
fn a_compressed_member_cut_by_the_end_of_the_archive_is_ok() {
    for rel in [
        "rar4/two_windows.rar",
        "rar_solid/two_windows.rar",
        "rar4/enc_headers.rar",
    ] {
        let arc = fixture(rel);
        assert_eq!(verdict(&arc), Verdict::Clean, "{rel}");
        let cut = &arc[..arc.len() * 3 / 5];
        assert_eq!(verdict(cut), Verdict::Clean, "{rel}");
    }
    let arc = fixture("rar4/enc_data.rar");
    assert_eq!(verdict(&arc), Verdict::Clean);
    match verdict(&arc[..arc.len() * 3 / 5]) {
        Verdict::PasswordProtected { reason } => {
            assert!(reason.contains("encrypted RAR member"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
}

/// An encryption header that opens, with no header read after it, is an
/// archive whose headers are not read.
#[test]
fn a_rar5_encryption_header_with_no_header_after_it_is_password_protected() {
    // Version 0, no check value, 2^0 iterations, a salt.
    let record = [vint(0), vint(0), vec![0], vec![7; 16]].concat();
    let arc = [RAR5.to_vec(), block5([vint(4), vint(0), record].concat())].concat();
    match verdict(&arc) {
        Verdict::PasswordProtected { reason } => {
            assert!(reason.contains("encrypted headers"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
}
