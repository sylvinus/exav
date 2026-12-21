//! YARA regexp and hex patterns with no longest match whose atom comes late,
//! in an object read in place: the answers are those of the object held in
//! memory, for the first match and for all of them.

use std::io::Cursor;

use exav_core::{
    ScanOptions, Scanner, Verdict, analyze, analyze_all, analyze_all_seekable, loader,
};

const RULES: usize = 48;
const SIZE: usize = 600_000;

/// Rules of patterns with no longest match, one token each, and an object
/// that holds the tokens at places spread over it, some twice, in other cases
/// and wide: the first atom of each is found late.
fn rules_and_object() -> (Vec<String>, Vec<u8>) {
    let (mut rules, mut state) = (Vec::new(), 0x2545_f491_u64);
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
        let (pattern, plant) = match i % 5 {
            0 => (format!("/{token}[a-f]+/"), format!("{token}abcdq")),
            1 => (
                format!("/{token}[a-f]+/ nocase wide ascii"),
                format!("{}ABCD", token.to_uppercase()),
            ),
            2 => (
                format!("{{ {} [0-] 61 62 }}", hex.join(" ")),
                format!("{token}abcdq"),
            ),
            3 => (
                format!("/{token}[a-f]+q/ fullword"),
                // Set off by spaces, or by letters that rule it out.
                match i % 2 {
                    0 => format!(" {token}abcdq "),
                    _ => format!("z{token}abcdqz"),
                },
            ),
            _ => (
                format!("/{token}.*q/s"),
                format!("{token}abcdq and q again"),
            ),
        };
        // A count, for some, and tokens that are not there or are there once.
        let condition = if i % 3 == 0 { "#a >= 2" } else { "$a" };
        rules.push(format!(
            "rule r{i} {{ strings: $a = {pattern} condition: {condition} }}\n"
        ));
        if i % 7 == 6 {
            continue;
        }
        let mut plant = plant.into_bytes();
        if i % 5 == 1 {
            plant.extend(format!("{token}abcd").bytes().flat_map(|b| [b, 0]));
        }
        // Where the rules do not look for them, and some of them twice.
        let mut spots = vec![5_000 + ((i * 17) % RULES) * step];
        if i % 3 == 0 && i % 7 != 3 {
            spots.push(5_000 + ((i * 17 + 7) % RULES) * step + 200);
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
/// of a seventh of it.
fn read_in_place() -> ScanOptions {
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 64 * 1024;
    opts.object_cache_bytes = 96 * 1024;
    opts.object_cache_block_bytes = 4096;
    opts
}

#[test]
fn the_first_match_of_late_patterns_is_that_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let size = object.len() as u64;
    // The rules before r4 are fullword ones that the letters around their
    // token rule out.
    let sets: [(Vec<usize>, Option<&str>); 3] = [
        (vec![3, 13, 23, 33, 43, 4], Some("YARA.r4")),
        (vec![0], Some("YARA.r0")),
        ((0..RULES).rev().collect(), None),
    ];
    for (which, expected) in sets {
        let db = database(&rules, which.clone());
        let want = signature(&analyze(&db, &object, &ScanOptions::default()).verdict);
        if let Some(expected) = expected {
            assert_eq!(want, expected);
        }
        let report =
            exav_core::scan_seekable(&db, Cursor::new(object.clone()), size, &read_in_place())
                .expect("scan");
        assert_eq!(signature(&report.verdict), want, "{which:?}");
    }
}

#[test]
fn all_the_matches_of_late_patterns_are_those_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let db = database(&rules, 0..RULES);
    let mut want: Vec<String> = analyze_all(&db, &object, &ScanOptions::default())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    want.sort();
    // Some rules match and some do not, or the comparison proves little.
    assert!(want.len() > RULES / 2 && want.len() < RULES, "{want:?}");
    let (got, _) = analyze_all_seekable(
        &db,
        Cursor::new(object.clone()),
        object.len() as u64,
        &read_in_place(),
    )
    .expect("scan");
    let mut got: Vec<String> = got.into_iter().map(|(name, _)| name).collect();
    got.sort();
    assert_eq!(got, want);
}
