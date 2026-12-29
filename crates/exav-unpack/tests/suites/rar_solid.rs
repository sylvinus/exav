//! Solid and multi-volume RAR archives.
//!
//! **Solid** is WinRAR's own default for `-s` and is what "Best" compression
//! produces, so it is the ordinary shape rather than an exotic one. The files in
//! a solid group are compressed as a single continuous stream: each member has
//! its own packed byte range and its own restarted bit reader, but the sliding
//! window, the Huffman tables and the PPMd model carry over from the member
//! before it.
//!
//! The failure mode that makes this worth testing is not an error. Decoding a
//! solid member against a fresh window **succeeds** and produces bytes, just
//! not the file's bytes. A signature that does not match garbage looks exactly
//! like a clean file, so these tests assert the decoded content, not merely that
//! decoding did not fail.
//!
//! **Multi-volume** members are the other half: a member split across
//! `.partN.rar` files has only part of its compressed data in any one of them,
//! and exav scans one file at a time. Those must be reported, never passed over.
//!
//! Fixtures were produced by **official RAR** (6.12 for RAR4, 7.23 for RAR5) and
//! the expected digests are of the original input files, so a member that
//! decoded wrongly fails the comparison whatever its CRC-32 says.
//!
//! Regenerate with:
//! ```sh
//! rar a -ma4 -s -m3 -ep solid_rar4.rar one.txt two.txt three.txt eicar.com
//! rar a      -s -m3 -ep solid_rar5.rar one.txt two.txt three.txt eicar.com
//! rar a -ma4 -v4k -m3 -ep vol_rar4.rar one.txt eicar.com
//! ```

use exav_unpack::{Budget, Entry, Format, Limits};

/// `sha256sum` of the files that went into the archives.
const ONE: &str = "30c2abfccdf15a28990bae7bb0efa2444d82af3ce7053ff493956ef9612f775d";
const TWO: &str = "41525b841bca7b5fbb85847bc9d0aab87c98d984a9b90a821e2c36081c84cc4b";
const THREE: &str = "5a78cb6ca1e22248ee58290f692000fdba3b41fa4fa35266d5a4055c07231776";
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

fn fixture(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/tests/fixtures/rar_solid/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    exav_unpack::read_fixture(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn members(blob: &[u8]) -> Vec<Entry> {
    members_with(blob, false)
}

/// Every member as the walk hands it over. One whose stream ends in an error
/// is reported as the scan reports it: with checksums verified, any error;
/// otherwise one that leaves content undecoded.
fn members_with(blob: &[u8], verify: bool) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut limits = Limits::default();
    limits.max_buffer_bytes = 8 * 1024 * 1024;
    limits.max_extracted_bytes = 16 * 1024 * 1024;
    let mut b = Budget::new(limits);
    b.set_verify_checksums(verify);
    let _ = exav_unpack::walk(Format::Rar, &blob, &mut b, &mut |meta, content, _| {
        let mut unsupported = meta.unsupported;
        let data = match content {
            None => Vec::new(),
            Some(exav_unpack::Member::Bytes(bytes)) => bytes,
            Some(exav_unpack::Member::Stream(reader)) => {
                let mut bytes = Vec::new();
                if let Err(e) = reader.read_to_end(&mut bytes)
                    && (verify || exav_unpack::decode_error_hides_content(&e))
                {
                    unsupported = Some("decode error");
                }
                bytes
            }
        };
        out.push(Entry {
            name: meta.name.clone(),
            data,
            comp_size: meta.comp_size,
            encrypted: meta.encrypted,
            unsupported,
            ..Entry::default()
        });
        None::<()>
    });
    out
}

/// Every member decoded, keyed by name, with nothing reported unreadable.
fn decoded(name: &str) -> Vec<(String, String)> {
    let e = members(&fixture(name));
    assert!(
        e.iter().all(|x| x.unsupported.is_none()),
        "{name}: every member of a solid group must decode, got {:?}",
        e.iter()
            .map(|x| (&x.name, x.unsupported))
            .collect::<Vec<_>>()
    );
    let mut got: Vec<(String, String)> = e
        .iter()
        .map(|x| (x.name.clone(), sha256_hex(&x.data)))
        .collect();
    got.sort();
    got
}

fn expected() -> Vec<(String, String)> {
    let mut want = vec![
        ("eicar.com".to_string(), EICAR.to_string()),
        ("one.txt".to_string(), ONE.to_string()),
        ("three.txt".to_string(), THREE.to_string()),
        ("two.txt".to_string(), TWO.to_string()),
    ];
    want.sort();
    want
}

#[test]
fn a_solid_rar4_group_decodes_every_member() {
    assert_eq!(
        decoded("solid_rar4.rar"),
        expected(),
        "each member after the first is decoded against the window its \
         predecessor left behind; getting that wrong yields plausible bytes \
         that are not the file"
    );
}

#[test]
fn a_solid_rar5_group_decodes_every_member() {
    assert_eq!(decoded("solid_rar5.rar"), expected());
}

/// Two members, not solid, made with RAR 7.23: `a.txt` with a 128 KiB
/// dictionary, then `b.bin` with 512 KiB, a random 132 KiB block repeated
/// after a marker. Every member was decoded on the first one's window, so the
/// second member's distances wrapped and it failed its CRC.
#[test]
fn each_member_is_decoded_on_its_own_window() {
    let mut got: Vec<(String, String)> = members(&fixture("two_windows.rar"))
        .iter()
        .map(|e| {
            assert!(e.unsupported.is_none(), "{}: {:?}", e.name, e.unsupported);
            (e.name.clone(), sha256_hex(&e.data))
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        [
            (
                "a.txt".to_string(),
                "3e608b23bf8d9706b2fdc9fd13ba3c874f13856ea95c5b6ae6b4be2f7761f1cc".to_string()
            ),
            (
                "b.bin".to_string(),
                "4f75c24fffa92da699feca067ac9883a0084205742283037dfc6dd7f4eb59bd8".to_string()
            ),
        ]
    );
}

/// A solid group made with RAR 7.23, `-mce+`: `a.txt`, then `code.zzz`,
/// synthetic x86 calls under the x86 filter. The filter converts addresses
/// relative to the member, and they were taken relative to the solid stream,
/// so every executable after the first member of a solid group failed its CRC.
#[test]
fn the_x86_filter_counts_from_the_start_of_its_member() {
    let e = members(&fixture("solid_x86.rar"));
    let code = e.iter().find(|e| e.name == "code.zzz").expect("code.zzz");
    assert!(code.unsupported.is_none(), "{:?}", code.unsupported);
    assert_eq!(
        sha256_hex(&code.data),
        "491d628a407e383cc1d068fc52372141c20153371449edaba359628caa00b502"
    );
}

#[test]
fn a_member_split_across_volumes_is_reported() {
    // Only part of `one.txt`'s compressed data is in this volume; the rest is in
    // a sibling file exav is not scanning. It cannot be decoded from here, so it
    // must be surfaced rather than skipped.
    let e = members(&fixture("vol_rar4.part01.rar"));
    assert!(
        e.iter().any(|x| x
            .unsupported
            .is_some_and(|w| w.contains("continues in another volume"))),
        "a split member must be reported as such, got {:?}",
        e.iter()
            .map(|x| (&x.name, x.unsupported))
            .collect::<Vec<_>>()
    );
}

#[test]
fn a_whole_member_in_a_later_volume_still_decodes() {
    // The last volume holds a member entirely, so the volume set must not make
    // the whole file unreadable.
    let e = members(&fixture("vol_rar4.part03.rar"));
    let eicar = e
        .iter()
        .find(|x| x.name.ends_with("eicar.com"))
        .unwrap_or_else(|| {
            panic!(
                "expected a decodable member, got {:?}",
                e.iter().map(|x| &x.name).collect::<Vec<_>>()
            )
        });
    assert_eq!(sha256_hex(&eicar.data), EICAR);
}

/// A file member of a RAR4 or RAR5 archive: its name, its header, where the
/// header records the data's CRC-32, and its packed data.
struct Layout {
    name: Vec<u8>,
    head: std::ops::Range<usize>,
    crc_at: usize,
    data: std::ops::Range<usize>,
    rar5: bool,
}

fn u16_le(d: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([d[at], d[at + 1]]))
}

fn u32_le(d: &[u8], at: usize) -> usize {
    u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize
}

/// A RAR5 variable-length integer at `at`: its value and where it ends.
fn vint(d: &[u8], mut at: usize) -> (usize, usize) {
    let mut v = 0;
    for shift in (0..).step_by(7) {
        let b = d[at];
        at += 1;
        v |= usize::from(b & 0x7F) << shift;
        if b & 0x80 == 0 {
            break;
        }
    }
    (v, at)
}

/// The file members of `d`, from its headers as the RAR format describes
/// them (RAR4: `technote.txt`; RAR5: rarlab's archive format page).
fn layout(d: &[u8]) -> Vec<Layout> {
    let mut out = Vec::new();
    if d.starts_with(b"Rar!\x1a\x07\x01\x00") {
        let mut p = 8;
        while p + 4 < d.len() {
            let (hsize, body) = vint(d, p + 4);
            let end = body + hsize;
            let (kind, q) = vint(d, body);
            let (hflags, mut q) = vint(d, q);
            if hflags & 0x01 != 0 {
                q = vint(d, q).1;
            }
            let mut data_size = 0;
            if hflags & 0x02 != 0 {
                (data_size, q) = vint(d, q);
            }
            if kind == 2 {
                let (fflags, q) = vint(d, q);
                let q = vint(d, q).1; // unpacked size
                let mut q = vint(d, q).1; // attributes
                if fflags & 0x02 != 0 {
                    q += 4; // mtime
                }
                assert!(fflags & 0x04 != 0, "a data CRC");
                let crc_at = q;
                let q = vint(d, q + 4).1; // compression
                let q = vint(d, q).1; // host OS
                let (len, q) = vint(d, q);
                out.push(Layout {
                    name: d[q..q + len].to_vec(),
                    head: p..end,
                    crc_at,
                    data: end..end + data_size,
                    rar5: true,
                });
            }
            p = end + data_size;
        }
    } else {
        let mut p = 0;
        while p + 7 <= d.len() {
            let (kind, flags, size) = (d[p + 2], u16_le(d, p + 3), u16_le(d, p + 5));
            let add = if flags & 0x8000 != 0 {
                u32_le(d, p + 7)
            } else {
                0
            };
            if kind == 0x74 {
                let name_at = p + 32 + if flags & 0x100 != 0 { 8 } else { 0 };
                out.push(Layout {
                    name: d[name_at..name_at + u16_le(d, p + 26)].to_vec(),
                    head: p..p + size,
                    crc_at: p + 16,
                    data: p + size..p + size + add,
                    rar5: false,
                });
            }
            p += size + add;
        }
    }
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = flate2::Crc::new();
    c.update(data);
    c.sum()
}

/// `d` with `name`'s recorded CRC-32 wrong and its header's own CRC right.
fn with_wrong_crc(d: &[u8], name: &[u8]) -> Vec<u8> {
    let mut d = d.to_vec();
    let m = layout(&d)
        .into_iter()
        .find(|m| m.name == name)
        .expect("the member");
    d[m.crc_at] ^= 1;
    if m.rar5 {
        let head = crc32(&d[m.head.start + 4..m.head.end]);
        d[m.head.start..m.head.start + 4].copy_from_slice(&head.to_le_bytes());
    } else {
        let head = (crc32(&d[m.head.start + 2..m.head.end]) & 0xFFFF) as u16;
        d[m.head.start..m.head.start + 2].copy_from_slice(&head.to_le_bytes());
    }
    d
}

/// Only a member's recorded CRC is wrong: it decodes to the file all the
/// same, and the members after it too, and all are handed over. A wrong
/// checksum is no reason not to scan bytes that are there.
#[test]
fn a_member_failing_only_its_crc_is_handed_over() {
    for archive in ["solid_rar4.rar", "solid_rar5.rar"] {
        for name in ["eicar.com", "one.txt"] {
            let blob = with_wrong_crc(&fixture(archive), name.as_bytes());
            let e = members(&blob);
            assert!(
                e.iter().all(|x| x.unsupported.is_none()),
                "{archive} {name}: {:?}",
                e.iter()
                    .map(|x| (&x.name, x.unsupported))
                    .collect::<Vec<_>>()
            );
            let mut got: Vec<(String, String)> = e
                .iter()
                .map(|x| (x.name.clone(), sha256_hex(&x.data)))
                .collect();
            got.sort();
            assert_eq!(got, expected(), "{archive} {name}");
        }
    }
}

/// The members decoded after one that failed, and not handed over, are
/// charged to the scan budget all the same: decoding them is work.
#[test]
fn members_decoded_and_not_handed_over_are_charged_to_the_scan() {
    let scanned = |blob: &[u8]| {
        let mut b = Budget::new(Limits::default());
        let before = b.remaining_scan();
        let mut sizes = Vec::new();
        let _ = exav_unpack::walk(Format::Rar, &blob, &mut b, &mut |m, c, _| {
            if let Some(exav_unpack::Member::Stream(r)) = c {
                let mut v = Vec::new();
                let _ = r.read_to_end(&mut v);
                sizes.push((m.name.clone(), v.len() as u64));
            }
            None::<()>
        });
        (before - b.remaining_scan(), sizes)
    };
    for archive in ["solid_rar4.rar", "solid_rar5.rar"] {
        let blob = fixture(archive);
        let (_, sizes) = scanned(&blob);
        let stale: u64 = sizes
            .iter()
            .filter(|(n, _)| n == "two.txt" || n == "three.txt")
            .map(|(_, s)| s)
            .sum();
        assert!(stale > 0, "{archive}: {sizes:?}");
        let mut broken = blob.clone();
        let one = layout(&broken)
            .into_iter()
            .find(|m| m.name == b"one.txt")
            .unwrap();
        broken[one.data].fill(0xFF);
        let (charged, _) = scanned(&broken);
        assert!(charged >= stale, "{archive}: {charged} < {stale}");
    }
}

/// What a walk charges for the members decoded and not handed over is all of
/// it: with one byte less than the walk needs, it stops on the scan limit,
/// in the member that crosses it.
#[test]
fn members_decoded_and_not_handed_over_stop_at_the_scan_limit() {
    for archive in ["solid_rar4.rar", "solid_rar5.rar"] {
        let mut blob = fixture(archive);
        let one = layout(&blob)
            .into_iter()
            .find(|m| m.name == b"one.txt")
            .unwrap();
        blob[one.data].fill(0xFF);
        let run = |max_scanned_bytes: u64| {
            let mut limits = Limits::default();
            limits.max_scanned_bytes = max_scanned_bytes;
            let mut b = Budget::new(limits);
            let r = exav_unpack::walk(Format::Rar, &blob.as_slice(), &mut b, &mut |_, c, _| {
                if let Some(exav_unpack::Member::Stream(r)) = c {
                    let _ = r.read_to_end(&mut Vec::new());
                }
                None::<()>
            });
            (r.map(|_| ()), max_scanned_bytes - b.remaining_scan())
        };
        let (r, needed) = run(Limits::default().max_scanned_bytes);
        r.unwrap();
        assert!(run(needed).0.is_ok(), "{archive}: exactly what it needs");
        let hit = run(needed - 1).0.expect_err(archive);
        assert!(hit.reason.contains("scan"), "{archive}: {}", hit.reason);
    }
}

/// A member whose packed data does not decode leaves the solid window out of
/// step with the stream, so the members after it decode against a fresh
/// window, to bytes that are not theirs. Those are reported, never handed
/// over as content, whatever their checksums say.
#[test]
fn members_decoded_after_one_that_failed_are_reported() {
    for archive in ["solid_rar4.rar", "solid_rar5.rar"] {
        let mut blob = fixture(archive);
        let one = layout(&blob)
            .into_iter()
            .find(|m| m.name == b"one.txt")
            .unwrap();
        blob[one.data].fill(0xFF);
        let e = members(&blob);
        let got: Vec<(&str, bool)> = e
            .iter()
            .map(|x| (x.name.as_str(), x.unsupported.is_some()))
            .collect();
        assert_eq!(
            got,
            [
                ("eicar.com", false),
                ("one.txt", true),
                ("three.txt", true),
                ("two.txt", true)
            ],
            "{archive}"
        );
        assert_eq!(sha256_hex(&e[0].data), EICAR, "{archive}");
    }
}

/// With checksums verified, a member failing its CRC is reported, and what
/// is handed over is the file.
#[cfg(feature = "checksums")]
#[test]
fn a_member_failing_its_crc_is_reported_when_checksums_are_verified() {
    for archive in ["solid_rar4.rar", "solid_rar5.rar"] {
        let blob = with_wrong_crc(&fixture(archive), b"one.txt");
        let e = members_verified(&blob);
        for x in &e {
            assert_eq!(
                x.unsupported.is_some(),
                x.name == "one.txt",
                "{archive} {}",
                x.name
            );
        }
    }
}

#[cfg(feature = "checksums")]
fn members_verified(blob: &[u8]) -> Vec<Entry> {
    members_with(blob, true)
}

#[cfg(feature = "checksums")]
#[test]
fn a_member_that_decodes_to_the_wrong_bytes_is_not_passed_off_as_content() {
    // Corrupting a solid member's packed data makes the decoder produce
    // *something* rather than fail. With checksums verified, the CRC RAR
    // records is what distinguishes "decoded" from "decoded correctly": a
    // member that fails it is reported, not handed over as the file.
    let mut raw = fixture("solid_rar4.rar");
    // Scribble over the middle of the archive body, well past the headers.
    let mid = raw.len() / 2;
    for b in &mut raw[mid..mid + 256] {
        *b ^= 0xFF;
    }

    let e = members_verified(&raw);
    for m in &e {
        if m.unsupported.is_some() {
            continue;
        }
        let d = sha256_hex(&m.data);
        assert!(
            [ONE, TWO, THREE, EICAR].contains(&d.as_str()),
            "member {} was handed over with content matching no input file",
            m.name
        );
    }
    assert!(
        e.iter().any(|x| x.unsupported.is_some()),
        "corrupting the stream must leave something reported unreadable"
    );
}

/// `sha256sum` of the inputs of the `rar_volumes` sets.
const TEXT: &str = "306e49d40e25318b97ad7628011238f0ed6af09880396518cd5a8e1cbe7efe19";
const NOISE: &str = "6987decf3255b53b0f8cf0da45aafacce4294578716058e11cd018a18e57035e";

/// Sets written by official RAR, each with `noise.bin` split across all three
/// of its volumes, joined and decoded. The inputs are made with:
/// ```python
/// r = random.Random(20261001)
/// open("text.txt", "w").write("".join(f"line {i}: the quick brown fox {r.randrange(10**6)}\n" for i in range(400)))
/// open("noise.bin", "wb").write(bytes(r.randrange(256) for _ in range(20000)))
/// ```
/// and the sets with RAR 7.23 (RAR5, which ends every volume with a
/// quick-open record) and RAR 6.12 (RAR4, old-style names):
/// ```sh
/// rar a -ma5 -m3 -v8k -ep set5.rar text.txt noise.bin
/// rar a -ma4 -m3 -vn -v8k -ep set4.rar text.txt noise.bin
/// ```
#[test]
fn a_real_volume_set_joins_into_its_archive() {
    for parts in [
        ["set5.part1.rar", "set5.part2.rar", "set5.part3.rar"],
        ["set4.rar", "set4.r00", "set4.r01"],
    ] {
        let vols: Vec<Vec<u8>> = parts
            .iter()
            .map(|p| fixture(&format!("../rar_volumes/{p}")))
            .collect();
        let refs: Vec<&[u8]> = vols.iter().map(Vec::as_slice).collect();
        let joined =
            exav_unpack::join_rar_volumes(&refs).unwrap_or_else(|e| panic!("{}: {e}", parts[0]));
        // Each RAR5 volume's quick-open record (a service header named `QO`,
        // its name length before it) indexes that volume alone, and is left
        // out of the join.
        let qo = |b: &[u8]| b.windows(3).filter(|w| w == b"\x02QO").count();
        if parts[0].starts_with("set5") {
            assert!(vols.iter().all(|v| qo(v) == 1));
            assert_eq!(qo(&joined), 0);
        }
        let mut got: Vec<(String, String)> = members(&joined)
            .iter()
            .map(|x| {
                assert!(
                    x.unsupported.is_none(),
                    "{}: {} {:?}",
                    parts[0],
                    x.name,
                    x.unsupported
                );
                (x.name.clone(), sha256_hex(&x.data))
            })
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("noise.bin".to_string(), NOISE.to_string()),
                ("text.txt".to_string(), TEXT.to_string())
            ],
            "{}",
            parts[0]
        );
        // Each volume alone reports the split member, never passes it over.
        for v in &vols {
            assert!(
                members(v)
                    .iter()
                    .any(|x| x.name == "noise.bin" && x.unsupported.is_some()),
                "{}: a lone volume",
                parts[0]
            );
        }
        // Each volume records its number, so a set missing its middle one is
        // refused rather than joined into a member that decodes to garbage.
        let gap = [refs[0], refs[2]];
        assert!(
            exav_unpack::join_rar_volumes(&gap).is_err(),
            "{}: the middle volume missing",
            parts[0]
        );
    }
}

/// The real sets with their last volume not given, or cut inside `noise.bin`:
/// the member before is whole, and `noise.bin` is what the volumes hold of it.
/// Not given, it is reported as continuing; cut, it is decoded as far as it
/// goes, as the member of an archive cut there is.
#[test]
fn a_real_volume_set_cut_at_its_end_gives_what_the_volumes_hold() {
    for parts in [
        ["set5.part1.rar", "set5.part2.rar", "set5.part3.rar"],
        ["set4.rar", "set4.r00", "set4.r01"],
    ] {
        let vols: Vec<Vec<u8>> = parts
            .iter()
            .map(|p| fixture(&format!("../rar_volumes/{p}")))
            .collect();
        let join = |last: Option<&[u8]>| {
            let mut refs: Vec<&[u8]> = vec![&vols[0], &vols[1]];
            refs.extend(last);
            let joined = exav_unpack::join_rar_volumes(&refs)
                .unwrap_or_else(|e| panic!("{}: {e}", parts[0]));
            members(&joined)
        };
        let text = |m: &[Entry]| {
            m.iter()
                .find(|x| x.name == "text.txt")
                .map(|x| (sha256_hex(&x.data), x.unsupported))
        };
        // Not given.
        let got = join(None);
        assert_eq!(text(&got), Some((TEXT.to_string(), None)), "{}", parts[0]);
        assert!(
            got.iter().any(|x| x.name == "noise.bin"
                && x.unsupported
                    .is_some_and(|w| w.contains("continues in another volume"))),
            "{}: {:?}",
            parts[0],
            got.iter()
                .map(|x| (&x.name, x.unsupported))
                .collect::<Vec<_>>()
        );
        // Cut inside the data of `noise.bin`.
        let cut = &vols[2][..vols[2].len() / 2];
        let got = join(Some(cut));
        assert_eq!(text(&got), Some((TEXT.to_string(), None)), "{}", parts[0]);
        let n = got.iter().find(|x| x.name == "noise.bin").unwrap();
        assert!(
            n.unsupported.is_none() && !n.data.is_empty() && n.data.len() < 20000,
            "{}: {} bytes, {:?}",
            parts[0],
            n.data.len(),
            n.unsupported
        );
    }
}

/// A RAR4 volume of an archive header and an end block that records `number`
/// as its volume number.
#[cfg(feature = "rar")]
fn rar4_volume_numbered(number: u16) -> Vec<u8> {
    // A block opens with the CRC-16 of the rest of its header.
    let block = |head: &[u8]| {
        let crc = (crc32(head) & 0xFFFF) as u16;
        [crc.to_le_bytes().to_vec(), head.to_vec()].concat()
    };
    let mut v = b"Rar!\x1a\x07\x00".to_vec();
    // Archive header: type 0x73, flags, size 13, and its reserved bytes.
    v.extend(block(&[0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
    // End block: type 0x7B, flags EARC_VOLNUMBER, size 9, the number.
    let mut end = vec![0x7B, 0x08, 0x00, 9, 0];
    end.extend_from_slice(&number.to_le_bytes());
    v.extend(block(&end));
    v
}

/// Found by `fuzz/fuzz_targets/volumes.rs`: the message for a volume that is
/// not the one its place in the set says added one to the 16-bit number it
/// read, which panicked at the largest (release builds check overflow).
#[cfg(feature = "rar")]
#[test]
fn a_volume_numbered_65535_is_refused_by_name_not_by_a_panic() {
    let first = rar4_volume_numbered(u16::MAX);
    let err = exav_unpack::join_rar_volumes(&[&first]).unwrap_err();
    assert!(err.contains("volume 65536"), "{err}");
    // And the one that is right joins.
    let ok = rar4_volume_numbered(0);
    assert!(exav_unpack::join_rar_volumes(&[&ok]).is_ok());
}

/// A RAR5 volume whose main header is flagged as a volume and, when given,
/// records `number` (an unsigned variable-length integer, up to 2^64 - 1).
#[cfg(feature = "rar")]
fn rar5_volume_numbered(number: Option<u64>) -> Vec<u8> {
    fn vint(mut x: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let b = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                out.push(b);
                return out;
            }
            out.push(b | 0x80);
        }
    }
    // Header type 1 (main), no header flags, archive flags: volume, and with
    // a number, the number-present bit.
    let mut body = vec![1u8, 0];
    body.extend(vint(if number.is_some() { 0x03 } else { 0x01 }));
    if let Some(n) = number {
        body.extend(vint(n));
    }
    let mut v = b"Rar!\x1a\x07\x01\x00".to_vec();
    v.extend_from_slice(&[0; 4]); // the header's CRC, which joining does not read
    v.extend(vint(body.len() as u64));
    v.extend(body);
    v
}

/// As above, for RAR5, whose volume number is a 64-bit integer.
#[cfg(feature = "rar")]
#[test]
fn a_rar5_volume_numbered_2_pow_64_minus_1_is_refused_by_name_not_by_a_panic() {
    let first = rar5_volume_numbered(None);
    let second = rar5_volume_numbered(Some(u64::MAX));
    let err = exav_unpack::join_rar_volumes(&[&first, &second]).unwrap_err();
    assert!(err.contains("part 2 is volume"), "{err}");
}
