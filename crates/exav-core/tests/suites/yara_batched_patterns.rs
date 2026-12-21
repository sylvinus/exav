//! Many YARA regexp and hex patterns in an object read in place through a
//! small cache, so that their state tables do not fit in memory together:
//! the answers are those of the object held in memory, for the first match
//! and for all of them, and the patterns are followed in a few reads of the
//! object, not one read each.

use std::cell::Cell;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::rc::Rc;

use exav_core::{
    ScanOptions, Scanner, Verdict, analyze, analyze_all, analyze_all_seekable, loader,
    scan_seekable,
};

const RULES: usize = 120;
const SIZE: usize = 600_000;
/// The object cache, which the memory of the regexp searches is too.
const CACHE: u64 = 48 * 1024;

/// A reader that counts the bytes it gives out.
struct Counted(Cursor<Vec<u8>>, Rc<Cell<usize>>);

impl Read for Counted {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(b)?;
        self.1.set(self.1.get() + n);
        Ok(n)
    }
}

impl Seek for Counted {
    fn seek(&mut self, p: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(p)
    }
}

/// Rules of regexp and hex patterns that have a longest match or none, one
/// token each, and an object that holds the tokens at places spread over it,
/// some twice and some not at all.
fn rules_and_object() -> (Vec<String>, Vec<u8>) {
    let (mut rules, mut state) = (Vec::new(), 0x1f2e_3d4c_u64);
    let mut object: Vec<u8> = (0..SIZE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            0x80 | (state % 128) as u8
        })
        .collect();
    let step = (SIZE - 10_000) / (RULES + 1);
    for i in 0..RULES {
        let token = format!("tok{i:04}");
        let hex: Vec<String> = token.bytes().map(|b| format!("{b:02x}")).collect();
        let pattern = match i % 4 {
            0 => format!("/{token}[a-f]{{1,6}}/"),
            1 => format!("{{ {} [0-4] 61 62 }}", hex.join(" ")),
            2 => format!("/{token}[a-f]+q/"),
            _ => format!("{{ {} [0-] 61 62 }}", hex.join(" ")),
        };
        let condition = if i % 3 == 0 { "#a >= 2" } else { "$a" };
        rules.push(format!(
            "rule r{i} {{ strings: $a = {pattern} condition: {condition} }}\n"
        ));
        if i % 9 == 8 {
            continue;
        }
        let plant = format!("{token}abcdq").into_bytes();
        let mut spots = vec![5_000 + ((i * 31) % RULES) * step];
        if i % 3 == 0 && i % 9 != 6 {
            spots.push(5_000 + ((i * 31 + 11) % RULES) * step + 300);
        }
        for at in spots {
            object[at..at + plant.len()].copy_from_slice(&plant);
        }
    }
    (rules, object)
}

/// A database of the rules `which`, in that order.
fn database(rules: &[String], which: impl IntoIterator<Item = usize>) -> Scanner {
    let text: String = which.into_iter().map(|i| rules[i].as_str()).collect();
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.yar", text.as_bytes(), false);
    l.build().expect("build database")
}

fn signature(v: &Verdict) -> String {
    match v {
        Verdict::Infected { signature, .. } => signature.clone(),
        other => panic!("expected a detection, got {other:?}"),
    }
}

/// The options of an object past `--max-object-bytes`, read through a cache
/// of 48 KiB, which the state tables of the searches share.
fn read_in_place() -> ScanOptions {
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 64 * 1024;
    opts.object_cache_bytes = CACHE;
    opts.object_cache_block_bytes = 4096;
    opts
}

#[test]
fn the_first_match_of_many_patterns_is_that_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let size = object.len() as u64;
    // The rules that are not in the object, then those that are, in several
    // orders.
    let sets: [Vec<usize>; 3] = [
        vec![8, 17, 26, 35, 44, 5],
        (0..RULES).collect(),
        (0..RULES).rev().collect(),
    ];
    for which in sets {
        let db = database(&rules, which.clone());
        let want = signature(&analyze(&db, &object, &ScanOptions::default()).verdict);
        let report =
            scan_seekable(&db, Cursor::new(object.clone()), size, &read_in_place()).expect("scan");
        assert_eq!(signature(&report.verdict), want, "{which:?}");
    }
}

#[test]
fn all_the_matches_of_many_patterns_are_those_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let db = database(&rules, 0..RULES);
    let mut want: Vec<String> = analyze_all(&db, &object, &ScanOptions::default())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    want.sort();
    // Some rules match and some do not, or the comparison proves little.
    assert!(want.len() > RULES / 2 && want.len() < RULES, "{want:?}");
    let reads = Rc::new(Cell::new(0));
    let reader = Counted(Cursor::new(object.clone()), reads.clone());
    let (got, _) =
        analyze_all_seekable(&db, reader, object.len() as u64, &read_in_place()).expect("scan");
    let mut got: Vec<String> = got.into_iter().map(|(name, _)| name).collect();
    got.sort();
    assert_eq!(got, want);
    // The patterns that do not fit in the memory together are followed in
    // reads of the object that each take as many as fit: 46 reads of the
    // object here, where a read each takes 137.
    let times = reads.get() as f64 / object.len() as f64;
    assert!(times < 90.0, "{times:.1} reads of the object");
}

/// A member of a gzip that no spill file takes, longer than the cache that
/// reads it, is decoded again where a read of it goes back: a rule that sums
/// the bytes between its ends, a read of its own after the read of the object,
/// is read in one pass over it. That costs the member's size once against
/// `--max-matcher-bytes`; read a window at a time, the decoder restarts for
/// each read-ahead and the same scan is a limit.
#[test]
fn a_rule_that_reads_a_range_of_a_member_decoded_again_is_one_pass_over_it() {
    use std::io::Write;
    const SIZE: usize = 24 << 20;
    // Noise of 4093 bytes repeated: a few KB of gzip for each MiB.
    let mut state = 0x9e37_79b9_u64;
    let block: Vec<u8> = (0..4093)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    let mut data: Vec<u8> = block.iter().cycle().take(SIZE).copied().collect();
    let signature = b"EXAV-TEST-SIGNATURE";
    data[SIZE - 5000..SIZE - 5000 + signature.len()].copy_from_slice(signature);
    let sum = data[1..SIZE - 1]
        .iter()
        .fold(0u32, |sum, &b| sum.wrapping_add(u32::from(b)));
    let rule = format!(
        "import \"hash\"\nrule near_the_end {{ strings: $s = \"EXAV-TEST-SIGNATURE\" \
         condition: $s and hash.checksum32(1, filesize - 2) == {sum} }}\n"
    );
    let mut l = loader::Builder::new();
    l.add_named_bytes("t.yar", rule.as_bytes(), false);
    let db = l.build().expect("build database");
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    gz.write_all(&data).unwrap();
    let gz = gz.finish().unwrap();
    assert!(gz.len() < 200_000, "{} bytes of gzip", gz.len());
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 1 << 20;
    opts.object_cache_bytes = 8 << 20;
    opts.object_cache_block_bytes = 1 << 20;
    opts.spill = None;
    let scan = |opts: &ScanOptions| {
        scan_seekable(&db, Cursor::new(gz.clone()), gz.len() as u64, opts)
            .expect("scan")
            .verdict
    };
    // Counted, decoded again where the read of it goes back (the samples of
    // text, the range): the scan takes about 8.5 times the member's size of
    // matcher bytes in all, of which the pass over the range is one. With the
    // range read a window at a time it takes 13 times.
    opts.limits.max_scanned_bytes = 10 * SIZE as u64;
    match scan(&opts) {
        Verdict::Infected { signature, .. } => assert_eq!(signature, "YARA.near_the_end"),
        other => panic!("{other:?}"),
    }
    // A meter with room for the first reading only ends it as a limit.
    opts.limits.max_scanned_bytes = 3 * SIZE as u64;
    match scan(&opts) {
        Verdict::LimitsExceeded { reason } => {
            assert!(reason.contains("--max-matcher-bytes"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
}
