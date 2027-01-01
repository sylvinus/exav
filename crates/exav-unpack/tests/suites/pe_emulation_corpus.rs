//! Coverage against real packed samples, when they are present.
//!
//! The technique tests pin *behaviour* with synthetic stubs; this one measures
//! *coverage* against binaries produced by the actual packers. The samples are
//! ordinary Windows utilities packed with each tool (not malware). The files
//! are the ones `packers/samples.txt` lists, at the dataset commit it pins, and
//! `make test-packers` fetches them into `corpus/packers/` (gitignored), with
//! the programs they were built from in `corpus/packers-original/`.
//!
//! The whole suite is skipped when that directory is absent, so a clean
//! checkout still passes. Where it runs, it is a ratchet: the packers listed as
//! fully working must unpack *every* sample, and the set as a whole must stay
//! above a floor. Both numbers are what the emulator does today, so any change
//! that loses a packer fails here rather than in a campaign three weeks later.
//!
//! A size says little about the image: a dump of the wrong memory can be large.
//! Where a sample has an original, the code of the dump is also compared with
//! the original's (`pe_fidelity`), and the packers in `MUST_MATCH_CODE` must
//! match on every such sample.
//!
//! Marked `#[ignore]`: running every stub to completion takes minutes, which does
//! not belong in a suite people run on every edit. Run it after touching the
//! emulator:
//!
//! ```text
//! make test-packers
//! ```

use super::pe_fidelity::{self, Verdict};
use exav_unpack::{Budget, Format, Limits, is_pepack, read_entry, walk};
use std::path::{Path, PathBuf};

/// Packers where every sample is expected to yield a reconstructed image.
const MUST_UNPACK: &[&str] = &[
    "ASPack",
    "Alienyze",
    "BeRoEXEPacker",
    "EXpressor",
    "Exe32pack",
    "FSG",
    "MEW",
    "MPRESS",
    "Molebox",
    "NSPack",
    "Neolite",
    "PECompact",
    "PEtite",
    "Packman",
    "RLPack",
    "UPX",
    "WinUpack",
    "Yoda-Crypter",
];

/// Packers where every sample must give a member named `<name>-emulated`: the
/// stub ran to the program's start, which is stricter than a full-size image
/// (`-emulated-partial` and allocation members do not count).
const MUST_REACH_START: &[&str] = &[
    "ASPack",
    "Alienyze",
    "BeRoEXEPacker",
    "EXpressor",
    "Exe32pack",
    "FSG",
    "MEW",
    "MPRESS",
    "Molebox",
    "NSPack",
    "Neolite",
    "PECompact",
    "PEtite",
    "Packman",
    "UPX",
    "Yoda-Crypter",
];

/// Packers where every sample must be told packed by [`is_pepack`], which is
/// what routes a file to the emulator. The other checks here force the format
/// and would not see a sample the detection misses.
const MUST_ROUTE: &[&str] = &["ASPack", "Yoda-Crypter"];

/// Fraction of *all* samples that must come back as a complete image: what 276
/// samples from 23 packers gave (247 of them, 89.4%), rounded down to two
/// digits.
///
/// The per-packer lists above are the sharper check: those packers work on
/// every sample, so one failure there is a regression, where a percentage point
/// of the total is drift.
const FLOOR: f64 = 0.89;

/// The packers whose every sample with an original has the original's code in
/// its dump: `pe_fidelity::Verdict::Match` for each. The others have a sample
/// that does not reach the program's start, a wrong entry point, or a dump
/// whose code addresses imports at another place.
const MUST_MATCH_CODE: &[&str] = &[
    "Alienyze",
    "BeRoEXEPacker",
    "EXpressor",
    "Exe32pack",
    "FSG",
    "MEW",
    "MPRESS",
    "Molebox",
    "NSPack",
    "PECompact",
    "PEtite",
    "Packman",
    "UPX",
    "Yoda-Crypter",
];

/// The files of the corpus: `samples.txt`, by packer.
const LIST: &str = include_str!("../packers/samples.txt");

struct Sample {
    /// The packer's folder under `corpus/packers/`.
    packer: String,
    name: String,
    /// The program it was built from, in `corpus/packers-original/`.
    original: Option<String>,
}

fn samples() -> Vec<Sample> {
    LIST.lines()
        .filter_map(|line| {
            let mut f = line.splitn(4, ' ');
            let (Some("packed"), Some(_hash), Some(original), Some(path)) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                return None;
            };
            let mut parts = path.split('/').skip(1);
            Some(Sample {
                packer: parts.next()?.replace(' ', "-"),
                name: parts.next()?.to_string(),
                original: (original != "-").then(|| original.to_string()),
            })
        })
        .collect()
}

fn corpus() -> Option<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("corpus");
    dir.join("packers").is_dir().then_some(dir)
}

fn read(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| {
        panic!(
            "{}: {e}: run `make test-packers` to fetch it",
            path.display()
        )
    })
}

/// Run one sample through the unpacker exactly as the scanner would: every
/// member the walk handed over counts, including those of a run a budget cut
/// short, which the scan examines before it ends on the limit. Returns the
/// largest member's size and whether a member named `<name>-emulated` came
/// back, which is the stub having reached the program's start (not
/// `-emulated-partial`, not an allocation member), with that member's bytes.
///
/// Size is the check that matters, not merely "a member came back". A packed
/// file decompresses to *more* than it occupies on disk, so a recovered image
/// smaller than the input is a run that stopped part-way, which is exactly how
/// a too-eager entry-point heuristic fails: it reports success while handing
/// back a half-decompressed image.
fn run_sample(file: &[u8]) -> Run {
    let mut limits = Limits::default();
    limits.max_extracted_bytes = 1 << 30;
    limits.max_buffer_bytes = 1 << 30;
    let mut b = Budget::new(limits);
    let mut run = Run {
        largest: 0,
        reached_start: false,
        dump: None,
    };
    let _ = walk::<()>(Format::PePacked, &file, &mut b, &mut |meta, content, b| {
        let at_start = meta.name.ends_with("-emulated");
        run.reached_start |= at_start;
        if let Ok(e) = read_entry(meta, content, b) {
            run.largest = run.largest.max(e.data.len());
            if at_start {
                run.dump = Some(e.data);
            }
        }
        None
    });
    run
}

struct Run {
    largest: usize,
    reached_start: bool,
    /// The `-emulated` member.
    dump: Option<Vec<u8>>,
}

#[test]
#[ignore = "minutes of emulation; run explicitly after touching the emulator"]
fn real_packed_samples_still_unpack() {
    let Some(root) = corpus() else {
        eprintln!("corpus/packers absent: run `make test-packers` to fetch it");
        return;
    };
    let list = samples();

    // Detection first, which is quick: the run below forces the format and
    // would not see a sample that detection leaves out, or a program it takes
    // for packed.
    let mut unrouted: Vec<String> = Vec::new();
    let mut original_routed: Vec<&str> = Vec::new();
    for sample in &list {
        if MUST_ROUTE.contains(&sample.packer.as_str())
            && !is_pepack(&read(
                &root.join("packers").join(&sample.packer).join(&sample.name),
            ))
        {
            unrouted.push(format!("{}/{}", sample.packer, sample.name));
        }
        if let Some(original) = &sample.original
            && is_pepack(&read(&root.join("packers-original").join(original)))
        {
            original_routed.push(original);
        }
    }
    assert!(
        unrouted.is_empty(),
        "packed samples that detection does not route to the emulator: {unrouted:?}"
    );
    assert!(
        original_routed.is_empty(),
        "programs that were not packed, taken for packed: {original_routed:?}"
    );

    let mut total = 0usize;
    let mut recovered = 0usize;
    let mut regressions: Vec<String> = Vec::new();
    let mut lost_start: Vec<String> = Vec::new();
    let mut off_code: Vec<String> = Vec::new();
    let mut reached = 0usize;
    // Samples by their code against the original's: match, match except the
    // imports, differs, no `-emulated` member, not comparable.
    let mut all_code = [0usize; 5];

    let mut packers: Vec<&str> = list.iter().map(|s| s.packer.as_str()).collect();
    packers.dedup();

    let started = std::time::Instant::now();
    for name in packers {
        let must = MUST_UNPACK.contains(&name);
        let must_start = MUST_REACH_START.contains(&name);
        let must_code = MUST_MATCH_CODE.contains(&name);
        let (mut seen, mut done, mut started_at) = (0usize, 0usize, 0usize);
        let (mut with_original, mut code) = (0usize, [0usize; 5]);
        let packer_started = std::time::Instant::now();
        for sample in list.iter().filter(|s| s.packer == name) {
            let data = read(&root.join("packers").join(name).join(&sample.name));
            if data.len() < 0x40 || &data[..2] != b"MZ" {
                continue;
            }
            let label = format!("{name}/{}", sample.name);
            total += 1;
            seen += 1;
            let run = run_sample(&data);
            if run.largest >= data.len() {
                recovered += 1;
                done += 1;
            }
            if run.reached_start {
                reached += 1;
                started_at += 1;
            } else if must_start {
                lost_start.push(label.clone());
            }
            if must && run.largest < data.len() {
                regressions.push(format!(
                    "{label} (recovered {} bytes from {})",
                    run.largest,
                    data.len()
                ));
            }
            let Some(original) = &sample.original else {
                continue;
            };
            with_original += 1;
            let original = read(&root.join("packers-original").join(original));
            let kind = match run
                .dump
                .as_deref()
                .map(|d| pe_fidelity::compare(&original, d))
            {
                None => 3,
                Some(Err(why)) => {
                    eprintln!("  {label}: not compared: {why}");
                    4
                }
                Some(Ok(f)) => {
                    if f.verdict != Verdict::Match {
                        eprintln!(
                            "  {label}: {:?}, {} of {} bytes differ ({} left out, {} in import names, \
                             {} in operands of moved slots), runs {:x?}, rebased {}, \
                             base differs and no relocations {}, same entry {}",
                            f.verdict,
                            f.differing,
                            f.compared,
                            f.ignored,
                            f.names,
                            f.references,
                            f.runs,
                            f.rebased,
                            f.base_differs_unrelocatable,
                            f.entry_same
                        );
                    }
                    f.verdict as usize
                }
            };
            code[kind] += 1;
            all_code[kind] += 1;
            if must_code && kind != Verdict::Match as usize {
                off_code.push(label);
            }
        }
        eprintln!(
            "{name:<16} {done:>2}/{seen:<2} start {started_at:>2}/{seen:<2} code {}/{with_original} \
             (imports {}, differs {}, no start {}, not compared {}) {:>6} ms",
            code[0],
            code[1],
            code[2],
            code[3],
            code[4],
            packer_started.elapsed().as_millis()
        );
    }
    eprintln!(
        "all: {recovered}/{total} start {reached}/{total} code {}/{} in {} ms",
        all_code[0],
        all_code.iter().sum::<usize>(),
        started.elapsed().as_millis()
    );

    assert!(total > 0, "corpus/packers exists but holds no PE samples");
    assert!(
        regressions.is_empty(),
        "packers that used to give back a full image no longer do: {regressions:?}"
    );
    assert!(
        lost_start.is_empty(),
        "packers whose every sample used to reach the program's start no longer do: {lost_start:?}"
    );
    assert!(
        off_code.is_empty(),
        "packers whose every dump used to hold the original's code no longer do: {off_code:?}"
    );
    let ratio = recovered as f64 / total as f64;
    assert!(
        ratio >= FLOOR,
        "only {recovered}/{total} packed samples yielded anything ({:.0}%), below the {:.0}% floor",
        ratio * 100.0,
        FLOOR * 100.0
    );
}

/// How the import table of an image reads, as the scanner reads it.
fn import_state(image: &[u8]) -> (&'static str, usize, usize) {
    use exav_pe_emu::pe::imports::{self, Function};
    use exav_pe_emu::pe::{Reading, RvaMap, field};
    let Some(pe) = exav_pe_emu::pe::Pe::parse(image) else {
        return ("no PE", 0, 0);
    };
    let Some(dir) = pe
        .directory(field::DIRECTORY_IMPORT)
        .filter(|dir| !dir.is_empty())
    else {
        return ("none", 0, 0);
    };
    let map = RvaMap::new(&pe, Reading::Clamscan);
    let Ok(read) = imports::read(image, dir, &|rva| map.offset(rva), pe.is_64(), usize::MAX) else {
        return ("unparsed", 0, 0);
    };
    let functions = read.libraries.iter().map(|l| l.functions.len()).sum();
    let unread = read
        .libraries
        .iter()
        .flat_map(|l| &l.functions)
        .filter(|f| matches!(f, Function::Unread))
        .count();
    let state = match (read.fault, read.libraries.is_empty(), unread) {
        (true, ..) => "fault",
        (_, true, _) => "empty",
        (_, _, 0) => "ok",
        _ => "unread entries",
    };
    (state, functions, unread)
}

/// What the import tables of the images the emulator dumps are: for each
/// sample, the state of the table of every member that is a dump, and a
/// tally. Measures, and asserts that no dump has a table that cannot be read.
#[test]
#[ignore = "minutes of emulation; run explicitly after touching the emulator"]
fn the_import_tables_of_the_dumps_read() {
    let Some(root) = corpus() else {
        eprintln!("corpus/packers absent: run `make test-packers` to fetch it");
        return;
    };
    let mut tally: std::collections::BTreeMap<&'static str, usize> = Default::default();
    let mut bad: Vec<String> = Vec::new();
    for sample in samples() {
        let data = read(&root.join("packers").join(&sample.packer).join(&sample.name));
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            continue;
        }
        let mut limits = Limits::default();
        limits.max_extracted_bytes = 1 << 30;
        limits.max_buffer_bytes = 1 << 30;
        let mut b = Budget::new(limits);
        let mut found = Vec::new();
        let _ = walk::<()>(
            Format::PePacked,
            &data.as_slice(),
            &mut b,
            &mut |meta, content, b| {
                if meta.name.contains("-emulated")
                    && let Ok(e) = read_entry(meta, content, b)
                {
                    found.push((meta.name.clone(), e.data));
                }
                None
            },
        );
        for (name, dump) in found {
            let (state, functions, unread) = import_state(&dump);
            *tally.entry(state).or_default() += 1;
            let kind = name.rsplit_once("-emulated").map_or("", |(_, k)| k);
            eprintln!(
                "{}/{} {kind:<14} {state:<15} {functions} imports, {unread} unread",
                sample.packer, sample.name
            );
            if !matches!(state, "ok" | "none") {
                bad.push(format!("{}/{} {kind}", sample.packer, sample.name));
            }
        }
    }
    eprintln!("tally: {tally:?}");
    assert!(
        bad.len() <= UNREAD_IMPORTS,
        "{} dumps whose imports do not read, more than the {UNREAD_IMPORTS} there were: {bad:?}",
        bad.len()
    );
}

/// Of the 245 dumps the samples give, those whose import table does not read:
/// four runs of RLPack that stop before the stub has resolved its imports (the
/// address tables hold what it will resolve), and five dumps of WinUpack whose
/// tables the rebuild finds no run of addresses for. Before the rebuild 166
/// did not read.
const UNREAD_IMPORTS: usize = 9;
