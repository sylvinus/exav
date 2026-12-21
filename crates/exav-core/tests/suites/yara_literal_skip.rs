//! Many YARA regexp and hex patterns that begin with literals, in an object
//! read in place through a small cache: the searches skip to where a literal
//! occurs, and the matches are those of the object in memory, for literals
//! that straddle the ends of the windows of the read as for the others.

use std::io::Cursor;

use exav_core::{
    ScanOptions, Scanner, Verdict, analyze, analyze_all, analyze_all_seekable, loader,
    scan_seekable,
};

const RULES: usize = 160;
const SIZE: usize = 400_000;
const SHAPES: usize = 10;

/// The pattern of rule `i`: its token, then one of ten shapes of what follows,
/// with and without a word boundary or a case, in text, wide or hex.
fn pattern(i: usize) -> String {
    let token = format!("tok{i:04}");
    let hex: Vec<String> = token.bytes().map(|b| format!("{b:02x}")).collect();
    match i % SHAPES {
        0 => format!("/{token}[a-f]+/"),
        1 => format!("/{token}[a-f]{{1,6}}/ nocase"),
        2 => format!("/({token}|alt{i:04})[a-f]+q/"),
        3 => format!("/\\b{token}[a-f]*/"),
        4 => format!("{{ {} [0-] 61 62 }}", hex.join(" ")),
        5 => format!("/{token}[a-f]+/ wide ascii"),
        6 => format!("/{token}[a-f]+/ fullword"),
        7 => format!("{{ {} ?? ?? 61 }}", hex.join(" ")),
        8 => format!("/Q{token}[a-f]+/"),
        _ => format!("/{}{token}[a-f]/", "0123456789abcdefghij".repeat(4)),
    }
}

/// What rule `i` matches, and so what is planted for it in the object.
fn plant(i: usize) -> Vec<u8> {
    let token = format!("tok{i:04}");
    match i % SHAPES {
        2 => format!("alt{i:04}abcq"),
        5 => token
            .bytes()
            .chain(*b"abcdq")
            .flat_map(|b| [b, 0])
            .map(char::from)
            .collect(),
        8 => format!("Q{token}abcdq"),
        9 => format!("{}{token}a", "0123456789abcdefghij".repeat(4)),
        _ => format!("{token}abcdq"),
    }
    .into_bytes()
}

/// The rules, and an object that holds each token of some of them near a
/// place where a window of a read ends, at every offset from it in turn:
/// the ends of the blocks of the cache and of its larger reads, some twice,
/// some after a byte that makes them not match.
fn rules_and_object() -> (Vec<String>, Vec<u8>) {
    let (mut rules, mut state) = (Vec::new(), 0x7a3c_91e5_u64);
    let mut object: Vec<u8> = (0..SIZE)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            0x80 | (state % 128) as u8
        })
        .collect();
    let mut crowd = std::collections::HashMap::new();
    for i in 0..RULES {
        rules.push(format!(
            "rule r{i} {{ strings: $a = {} condition: $a }}\n",
            pattern(i)
        ));
        if i % 8 == 7 {
            continue;
        }
        let bytes = plant(i);
        let size = [4096, 16384, 65536][i % 3];
        let edge = size * (1 + (i * 7) % (SIZE / size - 1));
        // Begins `i % len` bytes before the end of a window, so the plants
        // of all the rules between them fall across it at every offset; one
        // that finds another there goes back by as many times a hundred bytes.
        let before = *crowd.entry(edge).and_modify(|n| *n += 1).or_insert(0);
        let at = edge - 1 - i % bytes.len() - 100 * before;
        if (i / SHAPES).is_multiple_of(2) && matches!(i % SHAPES, 3 | 6) {
            // A word byte before the token: no boundary there.
            object[at - 1] = b'Z';
        }
        object[at..at + bytes.len()].copy_from_slice(&bytes);
        if i % 5 == 2 {
            let again = SIZE - 5000 - i * 7;
            object[again..again + bytes.len()].copy_from_slice(&bytes);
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
/// of `cache` bytes in blocks of 4096.
fn read_in_place(cache: u64) -> ScanOptions {
    let mut opts = ScanOptions::default();
    opts.limits.max_buffer_bytes = 64 * 1024;
    opts.object_cache_bytes = cache;
    opts.object_cache_block_bytes = 4096;
    opts
}

#[test]
fn the_first_match_of_patterns_that_skip_is_that_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let size = object.len() as u64;
    let sets: [Vec<usize>; 3] = [
        vec![7, 15, 23, 31, 39, 47, 5],
        (0..RULES).collect(),
        (0..RULES).rev().collect(),
    ];
    for which in sets {
        let db = database(&rules, which.clone());
        let want = signature(&analyze(&db, &object, &ScanOptions::default()).verdict);
        for cache in [48 * 1024, 4096 * 4] {
            let report = scan_seekable(
                &db,
                Cursor::new(object.clone()),
                size,
                &read_in_place(cache),
            )
            .expect("scan");
            assert_eq!(signature(&report.verdict), want, "{which:?}, {cache}");
        }
    }
}

#[test]
fn all_the_matches_of_patterns_that_skip_are_those_of_the_object_in_memory() {
    let (rules, object) = rules_and_object();
    let db = database(&rules, 0..RULES);
    let mut want: Vec<String> = analyze_all(&db, &object, &ScanOptions::default())
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    want.sort();
    // Some rules match and some do not, or the comparison proves little.
    assert!(
        want.len() > RULES / 2 && want.len() < RULES,
        "{}",
        want.len()
    );
    for cache in [48 * 1024, 4096 * 4] {
        let (got, _) = analyze_all_seekable(
            &db,
            Cursor::new(object.clone()),
            object.len() as u64,
            &read_in_place(cache),
        )
        .expect("scan");
        let mut got: Vec<String> = got.into_iter().map(|(name, _)| name).collect();
        got.sort();
        assert_eq!(got, want, "{cache}");
    }
}
