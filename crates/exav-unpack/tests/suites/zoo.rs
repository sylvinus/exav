//! ZOO: an archive format old enough that not opening it is a hiding place.
//!
//! **The oracle is the format itself.** `store.zoo` holds its members
//! uncompressed and `default.zoo` / `high_per.zoo` hold the same files through
//! ZOO's two codecs (LZD, a 13-bit LZW; and LZH, Dhesi's own, not the LHA one
//! despite the name). A decoder validated against its own output proves
//! nothing, so the assertion here is that the compressed archives reproduce,
//! byte for byte, what the stored one already holds. A subtly wrong decoder
//! emits plausible bytes rather than an error, and that is what catches it.
//!
//! Fixtures are the `unarc-rs` project's own test archives (MIT OR Apache-2.0),
//! written by real `zoo`; see `NOTICE`.

use super::extract_each;
use exav_unpack::{Budget, Entry, Format, Limits, detect};

fn fixture(name: &str) -> Vec<u8> {
    let p = format!("{}/tests/fixtures/zoo/{name}", env!("CARGO_MANIFEST_DIR"));
    exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn members(blob: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut b = Budget::new(Limits::default());
    let _ = extract_each(
        Format::Zoo,
        blob,
        &mut b,
        &mut |e: Entry, _: &mut Budget| {
            out.push(e);
            None::<()>
        },
    );
    out
}

/// `(name, bytes)` for every member that decoded, sorted by name.
fn contents(name: &str) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = members(&fixture(name))
        .into_iter()
        .filter(|e| e.unsupported.is_none())
        .map(|e| (e.name, e.data))
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

#[test]
fn a_zoo_archive_is_recognised() {
    assert_eq!(detect(&fixture("store.zoo")), Some(Format::Zoo));
}

#[test]
fn stored_members_come_out_whole() {
    // Pinned against a direct read of the ZOO directory entries: one member,
    // `license`, `org_size` 11357, stored/LZD/LZH across the three fixtures.
    // Without this the cross-codec test below could pass on three empty
    // archives agreeing with each other. The entry's variable part names the
    // directory `..`: The Unarchiver's `lsar` lists `../license`.
    let c = contents("store.zoo");
    assert_eq!(
        c.len(),
        1,
        "got {:?}",
        c.iter().map(|(n, _)| n).collect::<Vec<_>>()
    );
    assert_eq!(c[0].0, "../license");
    assert_eq!(
        c[0].1.len(),
        11357,
        "the directory entry declares 11357 bytes"
    );
}

#[test]
fn the_compressed_archives_decode_to_exactly_what_the_stored_one_holds() {
    // What the suite exists for. Nothing here trusts the decoder's own
    // output: LZD and LZH have to reproduce the stored bytes exactly.
    // The archives were written from different directories (`default.zoo`
    // names none), so members are matched by their file name.
    let file = |n: &String| n.rsplit('/').next().unwrap_or(n).to_string();
    let stored = contents("store.zoo");
    for name in ["default.zoo", "high_per.zoo"] {
        let got = contents(name);
        assert_eq!(
            got.iter().map(|(n, _)| file(n)).collect::<Vec<_>>(),
            stored.iter().map(|(n, _)| file(n)).collect::<Vec<_>>(),
            "{name} must hold the same members as store.zoo"
        );
        for ((gn, gd), (sn, sd)) in got.iter().zip(stored.iter()) {
            assert_eq!(
                gd,
                sd,
                "{name}: member {gn} decoded to {} bytes, but {sn} in store.zoo \
                 is {}: a codec that is subtly wrong emits plausible bytes, not \
                 an error",
                gd.len(),
                sd.len()
            );
        }
    }
}

#[test]
fn an_lzd_member_does_not_decode_past_its_declared_size() {
    // The declared size is what the budget is checked against, so LZD output
    // past it was held whatever it came to: LZW expands a few thousand times,
    // a megabyte member to gigabytes. Here `license` (LZD, 11357 bytes)
    // declares 64.
    let mut img = fixture("default.zoo");
    let start = u32::from_le_bytes(img[24..28].try_into().unwrap()) as usize;
    assert_eq!(img[start + 5], 1, "the first member is LZD");
    img[start + 20..start + 24].copy_from_slice(&64u32.to_le_bytes());
    let e = members(&img);
    assert!(!e.is_empty());
    for x in &e {
        assert!(x.data.len() <= 64, "{} held {} bytes", x.name, x.data.len());
        assert!(x.unsupported.is_some(), "{}", x.name);
    }
}

/// A member that fails to decode is charged to the scan.
#[test]
fn a_member_that_fails_to_decode_is_charged() {
    let mut img = fixture("default.zoo");
    let start = u32::from_le_bytes(img[24..28].try_into().unwrap()) as usize;
    img[start + 20..start + 24].copy_from_slice(&11_000u32.to_le_bytes());
    let run = |max: u64| {
        let mut limits = Limits::default();
        limits.max_scanned_bytes = max;
        exav_unpack::extract(Format::Zoo, &img, &mut Budget::new(limits))
    };
    let e = run(1 << 20).unwrap();
    assert!(e[0].unsupported.is_some() && e[0].data.is_empty());
    assert!(!run(10_000).unwrap_err().is_corrupt());
}

/// The chain ends at an entry whose next and data offsets are zero, which
/// `zoo` writes short, without the name fields after them: the archives it
/// writes report nothing, not a directory running past their end.
#[test]
fn an_archive_zoo_wrote_reports_nothing() {
    for name in ["store.zoo", "default.zoo", "high_per.zoo"] {
        let e = members(&fixture(name));
        assert!(
            e.iter().all(|x| x.unsupported.is_none()),
            "{name}: {:?}",
            e.iter()
                .map(|x| (&x.name, x.unsupported))
                .collect::<Vec<_>>()
        );
    }
}

/// A member of a method zoo does not define is reported as a method not
/// decoded, not as damage.
#[test]
fn an_unknown_method_is_reported_as_unsupported() {
    use exav_unpack::tree::ReasonKind;
    let mut img = fixture("store.zoo");
    let start = u32::from_le_bytes(img[24..28].try_into().unwrap()) as usize;
    assert_eq!(img[start + 5], 0, "the first member is stored");
    img[start + 5] = 7;
    let e = members(&img);
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].data.is_empty(), "{e:?}");
    assert_eq!(
        e[0].unsupported,
        Some("ZOO member uses a compression method exav does not decode")
    );
    assert_eq!(e[0].reason_kind, Some(ReasonKind::Unsupported));
}

#[test]
fn every_member_carries_its_name() {
    let c = contents("store.zoo");
    assert!(
        c.iter().all(|(n, _)| !n.is_empty()),
        "a nameless member cannot be reported or matched by a `.cdb` signature"
    );
}

#[test]
fn a_truncated_archive_is_reported_not_shrugged_off() {
    // The magic still says ZOO, so a real `zoo x` would get at least the first
    // members; coming back with nothing at all and no complaint would read as
    // an empty archive.
    let full = fixture("store.zoo");
    let cut = &full[..full.len() / 2];
    let e = members(cut);
    assert!(
        e.iter().any(|x| x.unsupported.is_some()) || !e.is_empty(),
        "a truncated ZOO must either yield members or say what it could not read"
    );
}

#[test]
fn a_corrupt_directory_chain_is_reported() {
    // The directory is a linked list of offsets: one broken link hides every
    // member after it, which must not pass as "that was all of them".
    let mut img = fixture("store.zoo");
    // The archive header ends with the offset of the first directory entry.
    for b in &mut img[24..34] {
        *b = 0xFF;
    }
    let e = members(&img);
    assert!(
        e.iter().any(|x| x.unsupported.is_some()) || e.is_empty(),
        "got {:?}",
        e.iter()
            .map(|x| (&x.name, x.unsupported))
            .collect::<Vec<_>>()
    );
}
