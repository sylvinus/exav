//! The `exav-pe-emu` command line.

use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

/// A PE32 whose entry point is `jmp $`: it writes nothing and never ends, so
/// only a budget stops it.
fn spinning_pe() -> Vec<u8> {
    let (pe, opt_size, raw) = (0x80usize, 0xe0usize, 0x400usize);
    let mut d = vec![0u8; raw + 0x200];
    d[..2].copy_from_slice(b"MZ");
    d[0x3c..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
    d[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    d[coff..coff + 2].copy_from_slice(&0x14cu16.to_le_bytes());
    d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    d[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    d[opt..opt + 2].copy_from_slice(&0x10bu16.to_le_bytes());
    d[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry point
    d[opt + 28..opt + 32].copy_from_slice(&0x40_0000u32.to_le_bytes()); // image base
    d[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    d[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    d[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    d[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    d[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes());
    let s0 = opt + opt_size;
    d[s0..s0 + 5].copy_from_slice(b".text");
    d[s0 + 8..s0 + 12].copy_from_slice(&0x1000u32.to_le_bytes());
    d[s0 + 12..s0 + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    d[s0 + 16..s0 + 20].copy_from_slice(&0x200u32.to_le_bytes());
    d[s0 + 20..s0 + 24].copy_from_slice(&(raw as u32).to_le_bytes());
    d[s0 + 36..s0 + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
    d[raw..raw + 2].copy_from_slice(&[0xeb, 0xfe]);
    d
}

/// Run `exav-pe-emu --report-only ARGS` on the spinning PE: the exit code,
/// stdout and stderr.
fn run_on_spinner(args: &[&str]) -> (Option<i32>, String, String) {
    run_on_spinner_with(args, &[])
}

/// `run_on_spinner` with the variables `env` set. The two budget variables are
/// otherwise unset, whatever the caller's environment holds.
fn run_on_spinner_with(args: &[&str], env: &[(&str, &str)]) -> (Option<i32>, String, String) {
    static RUN: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "exav-pe-emu-cli-spin-{}-{}",
        std::process::id(),
        RUN.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("spin.exe");
    std::fs::write(&file, spinning_pe()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_exav-pe-emu"))
        .env_remove("EXAV_MAX_PE_STUB_STEPS")
        .env_remove("EXAV_MAX_PE_IDLE_STEPS")
        .envs(env.iter().copied())
        .arg("--report-only")
        .args(args)
        .arg(&file)
        .output()
        .expect("run exav-pe-emu");
    let _ = std::fs::remove_dir_all(&dir);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn the_stub_budget_flag_sets_the_instruction_budget() {
    let (code, out, err) = run_on_spinner(&["--max-pe-stub-steps", "1000"]);
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(
        out.contains("instruction budget (1000 ticks) exhausted"),
        "{out} {err}"
    );
}

#[test]
fn the_idle_flag_sets_the_idle_window() {
    let (code, out, err) = run_on_spinner(&["--max-pe-idle-steps", "500"]);
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(out.contains("no progress in 500 ticks"), "{out} {err}");
}

/// `off` in any case, and `0`, lift a budget: the other one is then what
/// stops the run.
#[test]
fn off_lifts_a_budget_in_any_case() {
    for off in ["off", "OFF", "Off", "0"] {
        let (_, out, err) =
            run_on_spinner(&["--max-pe-stub-steps", off, "--max-pe-idle-steps", "500"]);
        assert!(
            out.contains("no progress in 500 ticks"),
            "{off}: {out} {err}"
        );

        let (_, out, err) =
            run_on_spinner(&["--max-pe-idle-steps", off, "--max-pe-stub-steps", "1000"]);
        assert!(
            out.contains("instruction budget (1000 ticks) exhausted"),
            "{off}: {out} {err}"
        );
    }
}

/// A usage error names the flag; `--ticks`, which the two flags replace, is
/// unknown.
#[test]
fn a_step_count_that_is_neither_a_number_nor_off_is_refused() {
    for flag in ["--max-pe-stub-steps", "--max-pe-idle-steps"] {
        for bad in ["many", "-1", "1k", ""] {
            let (code, out, err) = run_on_spinner(&[flag, bad]);
            assert_eq!(code, Some(2), "{flag} {bad:?}: {out} {err}");
            assert!(
                err.contains(&format!("{flag}: expected a number or `off`")),
                "{flag} {bad:?}: {err}"
            );
        }
    }
    let (code, _, err) = run_on_spinner(&["--ticks", "1000"]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains("unknown option --ticks"), "{err}");
}

const STUB_VAR: &str = "EXAV_MAX_PE_STUB_STEPS";
const IDLE_VAR: &str = "EXAV_MAX_PE_IDLE_STEPS";

#[test]
fn the_stub_budget_variable_sets_the_instruction_budget() {
    let (code, out, err) = run_on_spinner_with(&[], &[(STUB_VAR, "1000")]);
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(
        out.contains("instruction budget (1000 ticks) exhausted"),
        "{out} {err}"
    );
}

#[test]
fn the_idle_variable_sets_the_idle_window() {
    let (code, out, err) = run_on_spinner_with(&[], &[(IDLE_VAR, "500")]);
    assert_eq!(code, Some(1), "{out} {err}");
    assert!(out.contains("no progress in 500 ticks"), "{out} {err}");
}

/// `off` and `0` in a variable lift a budget as they do in a flag: the other
/// one is then what stops the run.
#[test]
fn off_through_a_variable_lifts_a_budget() {
    for off in ["off", "OFF", "0"] {
        let (_, out, err) = run_on_spinner_with(&[], &[(STUB_VAR, off), (IDLE_VAR, "500")]);
        assert!(
            out.contains("no progress in 500 ticks"),
            "{off}: {out} {err}"
        );

        let (_, out, err) = run_on_spinner_with(&[], &[(IDLE_VAR, off), (STUB_VAR, "1000")]);
        assert!(
            out.contains("instruction budget (1000 ticks) exhausted"),
            "{off}: {out} {err}"
        );
    }
}

/// The flag wins over the variable, which is not read when the flag is there.
#[test]
fn a_flag_wins_over_its_variable() {
    let (_, out, err) =
        run_on_spinner_with(&["--max-pe-stub-steps", "2000"], &[(STUB_VAR, "1000")]);
    assert!(
        out.contains("instruction budget (2000 ticks) exhausted"),
        "{out} {err}"
    );
    let (_, out, err) = run_on_spinner_with(&["--max-pe-idle-steps", "600"], &[(IDLE_VAR, "500")]);
    assert!(out.contains("no progress in 600 ticks"), "{out} {err}");

    let (_, out, err) =
        run_on_spinner_with(&["--max-pe-stub-steps", "2000"], &[(STUB_VAR, "many")]);
    assert!(
        out.contains("instruction budget (2000 ticks) exhausted"),
        "{out} {err}"
    );
}

/// A variable that is set and is neither a number nor `off`, an empty one
/// included, is a usage error that names it.
#[test]
fn a_variable_that_is_neither_a_number_nor_off_is_refused() {
    for var in [STUB_VAR, IDLE_VAR] {
        for bad in ["many", ""] {
            let (code, out, err) = run_on_spinner_with(&[], &[(var, bad)]);
            assert_eq!(code, Some(2), "{var}={bad:?}: {out} {err}");
            assert!(
                err.contains(&format!("{var}: expected a number or `off`")),
                "{var}={bad:?}: {err}"
            );
        }
    }
}

/// A file name that is not UTF-8 is a file to read, not a crash at start.
// Linux only: macOS refuses a file name that is not UTF-8.
#[cfg(target_os = "linux")]
#[test]
fn a_file_name_that_is_not_utf8_is_read() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = std::env::temp_dir().join(format!("exav-pe-emu-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join(OsStr::from_bytes(b"caf\xe9.exe"));
    std::fs::write(&file, b"not a PE").unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_exav-pe-emu"))
        .arg("--report-only")
        .arg(&file)
        .output()
        .expect("run exav-pe-emu");
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // Nothing to recover from it: 1, where a panic at start is 101.
    assert_eq!(out.status.code(), Some(1), "{stdout} {stderr}");
    assert!(stdout.contains("nothing recovered"), "{stdout} {stderr}");
}
