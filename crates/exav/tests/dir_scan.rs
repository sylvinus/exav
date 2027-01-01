//! `exav DIR` descends the whole tree; `exav --no-recursive DIR` stops at its
//! immediate files.
//!
//! Recursion is the default because a directory scanned one level deep reads, in
//! the output, exactly like one that was scanned in full and was clean: the
//! files never opened are indistinguishable from the files that were fine. That
//! is the one place exav's default differs from `clamscan DIR`, which needs `-r`
//! to descend. The counting and exit codes below were checked against ClamAV
//! 1.4.3 on the same trees: a clean directory exits 0, an infected one exits 1.

use std::process::Command;

// The binary's own temp-directory type, so the test suite needs no temp-file
// dependency either.
#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

fn eicar() -> &'static [u8] {
    exav_core::unpack::eicar()
}

fn exav() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_exav"));
    // Deliberately the built-in EICAR-only baseline (empty `-d`); exav otherwise
    // refuses to run with no real database.
    c.env("EXAV_ALLOW_NO_DB", "1");
    c
}

/// A tree with one clean file beside one infected file in a subdirectory: a
/// default scan reaches both, `--no-recursive` reaches only the first.
fn tree() -> (TempDir, TempDir) {
    let db = TempDir::new().unwrap();
    let dir = TempDir::new().unwrap();
    std::fs::write(dir.path().join("clean.txt"), b"nothing bad here\n").unwrap();
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).unwrap();
    std::fs::write(sub.join("deep.txt"), eicar()).unwrap();
    (db, dir)
}

/// Scan `dir` with the given extra flags; returns (exit code, stdout).
fn scan(db: &TempDir, dir: &TempDir, args: &[&str]) -> (i32, String) {
    let out = exav()
        .arg("-d")
        .arg(db.path())
        .args(args)
        .arg(dir.path())
        .output()
        .expect("run exav");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn a_named_directory_is_scanned_all_the_way_down() {
    // Naming a directory means the directory. Scanning only its top level
    // (which is what `clamscan` does, and what exav used to) reports a subset as
    // though it were the whole thing: the files never opened are, in the output,
    // indistinguishable from the ones that were fine.
    let (db, dir) = tree();
    let (code, stdout) = scan(&db, &dir, &[]);
    assert!(
        stdout.contains("clean.txt: OK"),
        "the directory's own files are scanned: {stdout}"
    );
    assert!(
        stdout.contains("deep.txt"),
        "and so are the ones below it: {stdout}"
    );
    assert!(
        stdout.contains("Scanned directories: 2"),
        "both directories were descended into: {stdout}"
    );
    assert!(
        stdout.contains("Scanned files: 2"),
        "both files were there to scan: {stdout}"
    );
    // The fixture's only infected file is the one in the subdirectory, so the
    // exit code is itself the evidence that the descent happened.
    assert!(
        stdout.contains("deep.txt: Eicar-Test-Signature FOUND"),
        "{stdout}"
    );
    assert_eq!(
        code, 1,
        "the detection below the top level counts: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn a_signature_file_that_is_left_out_is_warned_of_in_one_line() {
    let (db, dir) = tree();
    std::os::unix::fs::symlink("gone.ndb", db.path().join("broken.ndb")).unwrap();
    let out = exav()
        .arg("-d")
        .arg(db.path())
        .arg(dir.path())
        .output()
        .expect("run exav");
    let stderr = String::from_utf8_lossy(&out.stderr);
    let warned: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("were not loaded"))
        .collect();
    assert_eq!(warned.len(), 1, "{stderr}");
    assert!(warned[0].contains("broken.ndb: "), "{stderr}");
    assert_eq!(out.status.code(), Some(1), "the scan goes on: {stderr}");
}

/// What follows a bare `--` is a path, whatever it starts with: `-r` is a flag
/// of clamscan's that is refused elsewhere.
#[test]
fn a_file_named_as_a_flag_is_scanned_after_two_dashes() {
    let (db, dir) = tree();
    std::fs::write(dir.path().join("-r"), eicar()).unwrap();
    let out = exav()
        .current_dir(dir.path())
        .arg("-d")
        .arg(db.path())
        .args(["--", "-r"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("-r: Eicar-Test-Signature FOUND"),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn an_infected_file_in_the_directory_itself_exits_1() {
    let (db, dir) = tree();
    std::fs::write(dir.path().join("bad.txt"), eicar()).unwrap();
    let (code, stdout) = scan(&db, &dir, &[]);
    assert!(
        stdout.contains("bad.txt: Eicar-Test-Signature FOUND"),
        "{stdout}"
    );
    assert_eq!(code, 1, "a detection exits 1, as clamscan does: {stdout}");
}

#[test]
fn no_recursive_stops_at_the_top_level() {
    let (db, dir) = tree();
    let (code, stdout) = scan(&db, &dir, &["--no-recursive"]);
    assert!(
        stdout.contains("clean.txt: OK"),
        "the directory's own files are still scanned: {stdout}"
    );
    assert!(
        !stdout.contains("deep.txt"),
        "the subdirectory is left alone: {stdout}"
    );
    assert!(
        stdout.contains("Scanned directories: 1"),
        "the named directory counts, the one below it does not: {stdout}"
    );
    assert_eq!(
        code, 0,
        "the infected file below was never opened, so nothing was found: {stdout}"
    );
}

/// The filters apply to the immediate files too: the walk is the same walk,
/// and a directory scanned under `--exclude` that ignored it would scan more
/// than was asked for.
#[test]
fn exclude_applies_at_the_top_level_too() {
    let (db, dir) = tree();
    std::fs::write(dir.path().join("bad.txt"), eicar()).unwrap();
    // `--no-recursive` so the fixture's own infected file below is out of the
    // way and this test is about the filter and nothing else. The pattern is
    // matched against the whole path, and the temporary directory's name has
    // random hex digits, which `bad` alone matched now and then.
    let (code, stdout) = scan(&db, &dir, &["--no-recursive", "--exclude", r"/bad\.txt$"]);
    assert!(!stdout.contains("bad.txt"), "{stdout}");
    assert!(stdout.contains("clean.txt: OK"), "{stdout}");
    assert_eq!(code, 0, "{stdout}");
}

/// One clean file among entries a walk does not scan: links to a file, to
/// nothing and to a directory, a FIFO and a socket.
#[cfg(unix)]
fn tree_of_skipped() -> (TempDir, TempDir) {
    use std::os::unix::fs::symlink;
    let db = TempDir::new().unwrap();
    let dir = TempDir::new().unwrap();
    let at = |name: &str| dir.path().join(name);
    std::fs::write(at("plain"), b"nothing bad here\n").unwrap();
    std::fs::create_dir(at("sub")).unwrap();
    symlink("plain", at("link")).unwrap();
    symlink("nowhere", at("dangling")).unwrap();
    symlink("sub", at("dirlink")).unwrap();
    let made = Command::new("mkfifo").arg(at("fifo")).status().unwrap();
    assert!(made.success());
    drop(std::os::unix::net::UnixListener::bind(at("sock")).unwrap());
    (db, dir)
}

#[cfg(unix)]
#[test]
fn a_walk_names_what_it_does_not_scan() {
    let (db, dir) = tree_of_skipped();
    let line = |name: &str, what: &str| format!("{}: {what}\n", dir.path().join(name).display());
    let (code, stdout) = scan(&db, &dir, &[]);
    for name in ["link", "dangling", "dirlink"] {
        assert!(stdout.contains(&line(name, "Symbolic link")), "{stdout}");
    }
    for name in ["fifo", "sock"] {
        assert!(
            stdout.contains(&line(name, "Not supported file type")),
            "{stdout}"
        );
    }
    // Named, and counted nowhere, as clamscan.
    assert!(stdout.contains("Scanned files: 1\n"), "{stdout}");
    assert!(!stdout.contains("Total errors"), "{stdout}");
    assert_eq!(code, 0, "{stdout}");

    let (code, stdout) = scan(&db, &dir, &["--quiet"]);
    assert_eq!((code, stdout.as_str()), (0, ""));

    // What is excluded is not named either.
    let (_, stdout) = scan(&db, &dir, &["--exclude", "link$"]);
    assert!(!stdout.contains(&line("link", "Symbolic link")), "{stdout}");

    // Under `--json` stdout holds records only.
    let out = exav()
        .arg("-d")
        .arg(db.path())
        .arg("--json")
        .arg(dir.path())
        .output()
        .expect("run exav");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.lines().all(|l| l.starts_with('{')), "{stdout}");
    assert!(stderr.contains(&line("link", "Symbolic link")), "{stderr}");
}

/// A link named on the command line is followed, and the directory behind it is
/// counted like any other.
#[cfg(unix)]
#[test]
fn a_linked_directory_named_as_the_root_is_walked_and_counted() {
    let (db, dir) = tree();
    let holder = TempDir::new().unwrap();
    let root = holder.path().join("root");
    std::os::unix::fs::symlink(dir.path(), &root).unwrap();
    let out = exav()
        .arg("-d")
        .arg(db.path())
        .arg(&root)
        .output()
        .expect("run exav");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Scanned directories: 2\n"), "{stdout}");
    assert!(!stdout.contains("Symbolic link"), "{stdout}");
}

/// An empty directory is a scan of nothing, not an error: clamscan reports zero
/// files and exits 0.
#[test]
fn an_empty_directory_is_clean() {
    let db = TempDir::new().unwrap();
    let dir = TempDir::new().unwrap();
    let (code, stdout) = scan(&db, &dir, &[]);
    assert!(stdout.contains("Scanned files: 0"), "{stdout}");
    assert_eq!(code, 0, "{stdout}");
}

#[test]
fn several_workers_give_the_output_of_one() {
    let db = TempDir::new().unwrap();
    let dir = TempDir::new().unwrap();
    // The first file takes the longest, so that the others finish before it.
    std::fs::write(dir.path().join("a"), vec![b'x'; 16 << 20]).unwrap();
    for i in 0..12 {
        let body: &[u8] = if i % 5 == 0 { eicar() } else { b"clean" };
        std::fs::write(dir.path().join(format!("b{i:02}")), body).unwrap();
    }
    // All but the summary's time, which is the last line.
    let lines = |args: &[&str]| {
        let (code, stdout) = scan(&db, &dir, args);
        let kept: Vec<String> = stdout
            .lines()
            .filter(|l| !l.starts_with("Time:"))
            .map(str::to_string)
            .collect();
        (code, kept)
    };
    let one = lines(&[]);
    assert_eq!(one.0, 1, "{:?}", one.1);
    assert_eq!(lines(&["--workers", "4"]), one);
}
