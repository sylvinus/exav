//! A one-shot run that `--max-scan-secs` ends keeps the exit code of what it had
//! already found.
//!
//! The alarm ends the process from a signal handler, which can read nothing but
//! atomics. A fixed exit code there turned a run that had reported a detection
//! into a `3`, and `--partial-as` could not change it: the order the exit codes
//! are documented in (a detection, then an error, then a partial file) stopped
//! applying the moment the clock did.

#![cfg(unix)]

use std::process::{Command, Output};

#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;
mod stored_zip;

fn exav() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_exav"));
    c.env("EXAV_ALLOW_NO_DB", "1");
    c
}

/// A sparse file that takes seconds to scan and no disk.
fn slow(dir: &TempDir) -> std::path::PathBuf {
    let f = dir.path().join("zeros.bin");
    std::fs::File::create(&f).unwrap().set_len(4 << 30).unwrap();
    f
}

fn run(args: &[&str], paths: &[&std::path::Path]) -> Output {
    exav()
        .args(["--max-scan-secs", "1"])
        .args(args)
        .args(paths)
        .output()
        .unwrap()
}

#[test]
fn a_detection_already_reported_stays_a_one() {
    let dir = TempDir::new().unwrap();
    let hit = dir.path().join("a-eicar.txt");
    std::fs::write(&hit, exav_core::unpack::eicar()).unwrap();
    let zeros = slow(&dir);
    let o = run(&[], &[&hit, &zeros]);
    let out = String::from_utf8_lossy(&o.stdout);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(out.contains("FOUND"), "{out}{err}");
    assert!(
        err.contains("exceeded --max-scan-secs"),
        "the alarm did not end the run: {err}"
    );
    assert_eq!(o.status.code(), Some(1), "{out}{err}");
    // Whatever `--partial-as` says about the file that ran out of time, and
    // however the detection was reported.
    for mode in [&[][..], &["--all-matches"], &["--profile"], &["--json"]] {
        let args = [&["--partial-as", "ok"], mode].concat();
        let o = run(&args, &[&hit, &zeros]);
        assert_eq!(o.status.code(), Some(1), "{mode:?}");
    }
}

/// A policy that passes the file that ran out of time does not pass a partial
/// of another kind reported before it.
#[test]
fn a_partial_already_reported_stays_a_three() {
    let dir = TempDir::new().unwrap();
    let locked = dir.path().join("a.zip");
    std::fs::write(
        &locked,
        stored_zip::zip(&[("a", 1, 0, b"0123456789abcdef")]),
    )
    .unwrap();
    let zeros = slow(&dir);
    let o = run(&["--partial-as", "limits-exceeded=ok"], &[&locked, &zeros]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("PASSWORD-PROTECTED PARTIAL"), "{out}");
    assert_eq!(o.status.code(), Some(3), "{out}");
}

/// A folder scan of several files at once says what it has, in the order of the
/// files, and names those it has not scanned.
#[test]
fn a_folder_scanned_several_at_once_prints_what_is_done() {
    let dir = TempDir::new().unwrap();
    let folder = dir.path().join("in");
    std::fs::create_dir(&folder).unwrap();
    std::fs::write(folder.join("a-eicar.txt"), exav_core::unpack::eicar()).unwrap();
    let zeros = std::fs::File::create(folder.join("b-zeros.bin")).unwrap();
    std::fs::write(folder.join("c.txt"), b"plain").unwrap();
    let log = dir.path().join("log");
    let names = |out: &str| -> Vec<String> {
        out.lines()
            .filter_map(|l| l.split_once(": "))
            // Not the summary of a run that finished.
            .filter(|(path, _)| path.contains('/'))
            .map(|(path, _)| path.rsplit('/').next().unwrap().to_string())
            .collect()
    };
    // The order of the files, from a run that has time for all of them.
    let all = exav().arg(&folder).output().unwrap();
    let all = names(&String::from_utf8_lossy(&all.stdout));
    assert_eq!(all.len(), 3);
    zeros.set_len(4 << 30).unwrap();

    let o = run(
        &["--workers", "2", "--log", log.to_str().unwrap()],
        &[&folder],
    );
    let out = String::from_utf8_lossy(&o.stdout);
    assert_eq!(names(&out), all, "{out}");
    assert!(out.contains("a-eicar.txt: "), "{out}");
    assert!(out.contains(" FOUND\n"), "{out}");
    assert!(
        out.contains(
            "b-zeros.bin: not scanned, --max-scan-secs was reached LIMITS-EXCEEDED PARTIAL\n"
        ),
        "{out}"
    );
    assert!(out.contains("c.txt: OK\n"), "{out}");
    assert_eq!(o.status.code(), Some(1), "{out}");
    // The log has the same lines, then the note that ended the run.
    let logged = std::fs::read_to_string(&log).unwrap();
    assert!(logged.starts_with(&*out), "{logged}");

    std::fs::remove_file(folder.join("a-eicar.txt")).unwrap();
    let o = run(&["--workers", "2", "--json"], &[&folder]);
    let out = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<serde_json::Value> = out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{out}");
    let of = |name: &str| {
        lines
            .iter()
            .find(|l| l["file"].as_str().unwrap().ends_with(name))
            .unwrap()
    };
    assert_eq!(of("b-zeros.bin")["status"], "PARTIAL", "{out}");
    assert_eq!(of("b-zeros.bin")["category"], "LIMITS-EXCEEDED", "{out}");
    assert_eq!(of("c.txt")["status"], "OK", "{out}");
    assert_eq!(o.status.code(), Some(3), "{out}");

    // A policy that passes it changes the code, not what the line says.
    let o = run(&["--workers", "2", "--partial-as", "ok"], &[&folder]);
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(out.contains("b-zeros.bin: not scanned"), "{out}");
    assert_eq!(o.status.code(), Some(0), "{out}");
}

#[test]
fn an_error_already_reported_stays_a_two() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("not-there.txt");
    let zeros = slow(&dir);
    let o = run(&[], &[&missing, &zeros]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn the_file_that_ran_out_of_time_is_what_partial_as_says() {
    let dir = TempDir::new().unwrap();
    let zeros = slow(&dir);
    let by = |policy: &[&str]| run(policy, &[&zeros]).status.code();
    assert_eq!(by(&[]), Some(3));
    assert_eq!(by(&["--partial-as", "ok"]), Some(0));
    assert_eq!(by(&["--partial-as", "found"]), Some(1));
    assert_eq!(by(&["--partial-as", "error"]), Some(2));
    assert_eq!(by(&["--partial-as", "limits-exceeded=ok"]), Some(0));
}

/// `--clamav-compat` passes what could not be examined, and a run the alarm
/// ended has files it never opened: it exits with clamscan's error code.
#[test]
fn a_run_cut_short_under_clamav_compat_does_not_exit_zero() {
    let dir = TempDir::new().unwrap();
    let zeros = slow(&dir);
    let after = dir.path().join("b.txt");
    std::fs::write(&after, b"not reached").unwrap();
    // The size limit compat brings would end the slow file in time.
    let o = run(
        &["--clamav-compat", "--max-input-bytes", "off"],
        &[&zeros, &after],
    );
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("exceeded --max-scan-secs"), "{err}");
    assert_eq!(o.status.code(), Some(2), "{err}");
}

/// A policy given with `--partial-as` wins over the one `--clamav-compat`
/// brings, here too.
#[test]
fn a_policy_given_beside_clamav_compat_decides_a_run_cut_short() {
    let dir = TempDir::new().unwrap();
    let zeros = slow(&dir);
    for (policy, code) in [("limits-exceeded=ok", 0), ("found", 1), ("partial", 3)] {
        let args = [
            "--clamav-compat",
            "--max-input-bytes",
            "off",
            "--partial-as",
            policy,
        ];
        let o = run(&args, &[&zeros]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("exceeded --max-scan-secs"), "{err}");
        assert_eq!(o.status.code(), Some(code), "{policy}: {err}");
    }
}
