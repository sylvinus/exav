//! `--detect` and `--dlp-*`: the heuristics a default build carries run when
//! asked, and a build without them refuses the options.

use std::process::{Command, Output};

#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

/// The scan of a page with a link whose text names one site and whose target
/// is another.
fn scan(args: &[&str], vars: &[(&str, &str)]) -> Output {
    let dir = TempDir::new().unwrap();
    let page = dir.path().join("mail.html");
    std::fs::write(
        &page,
        br#"<html><body><a href="http://evil.example/login">https://www.paypal.com/signin</a></body></html>"#,
    )
    .unwrap();
    Command::new(env!("CARGO_BIN_EXE_exav"))
        .env_remove("EXAV_DETECT")
        .env_remove("EXAV_NO_DETECT")
        .env_remove("EXAV_DLP_CREDIT_CARDS")
        .env_remove("EXAV_DLP_SSNS")
        .env("EXAV_ALLOW_NO_DB", "1")
        .envs(vars.iter().copied())
        .args(args)
        .arg(&page)
        .output()
        .unwrap()
}

#[cfg(feature = "phishing")]
#[test]
fn detect_phishing_runs_in_a_default_build() {
    let out = scan(&["--detect", "phishing"], &[]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Heuristics.Phishing.Email.SpoofedDomain FOUND"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Exit 2, naming the feature to build with.
#[cfg(any(not(feature = "phishing"), not(feature = "dlp")))]
fn assert_refused(out: &Output, feature: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stderr.contains(&format!("--features {feature}")),
        "{stderr}"
    );
}

#[cfg(not(feature = "phishing"))]
#[test]
fn a_build_without_phishing_refuses_the_detector() {
    for list in ["phishing", "all", "macros,phishing"] {
        assert_refused(&scan(&["--detect", list], &[]), "phishing");
        assert_refused(&scan(&[], &[("EXAV_DETECT", list)]), "phishing");
    }
    for args in [
        &["--detect", "macros"][..],
        &["--detect", "all", "--no-detect", "phishing"],
    ] {
        let out = scan(args, &[]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {out:?}");
    }
}

#[cfg(not(feature = "dlp"))]
#[test]
fn a_build_without_dlp_refuses_its_options() {
    for (flag, var) in [
        ("--dlp-credit-cards", "EXAV_DLP_CREDIT_CARDS"),
        ("--dlp-ssns", "EXAV_DLP_SSNS"),
    ] {
        assert_refused(&scan(&[flag, "1"], &[]), "dlp");
        assert_refused(&scan(&[], &[(var, "1")]), "dlp");
    }
}
