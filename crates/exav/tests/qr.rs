//! `--qr` through the command line: the payload of a QR code in an
//! image is matched and its link judged by `--detect phishing` (feature `qr`),
//! and a build without the feature refuses the flag rather than scan as if.
//! `fixtures/qr/login.png` is a code for
//! `https://www.paypal.com@evil.example/login`, drawn by the `qrcode` crate.

use std::path::Path;
use std::process::Command;

#[path = "../src/tmpfile.rs"]
mod tmpfile;
use tmpfile::TempDir;

const PNG: &[u8] = include_bytes!("fixtures/qr/login.png");

fn sigs(words: &str) -> TempDir {
    let d = TempDir::new().unwrap();
    let hex: String = words.bytes().map(|b| format!("{b:02x}")).collect();
    std::fs::write(d.path().join("t.ndb"), format!("Test.Qr:7:*:{hex}\n")).unwrap();
    d
}

fn scan(db: &Path, file: &Path, extra: &[&str]) -> (i32, String) {
    scan_env(db, file, extra, &[])
}

fn scan_env(db: &Path, file: &Path, extra: &[&str], vars: &[(&str, &str)]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_exav"))
        .arg("-d")
        .arg(db)
        .args(extra)
        .arg(file)
        .env_remove("EXAV_QR")
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

fn image() -> (TempDir, std::path::PathBuf) {
    let dir = TempDir::new().unwrap();
    let p = dir.path().join("scan-me.png");
    std::fs::write(&p, PNG).unwrap();
    (dir, p)
}

#[cfg(feature = "qr")]
#[test]
fn a_codes_payload_is_found_and_its_link_judged_only_with_the_flag() {
    let (_dir, file) = image();
    let db = sigs("evil.example/login");
    let (code, out) = scan(db.path(), &file, &["--qr"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Test.Qr FOUND"), "{out}");
    let (code, out) = scan(db.path(), &file, &[]);
    assert_eq!(code, 0, "{out}");
    let none = sigs("never present");
    let (code, out) = scan(none.path(), &file, &["--qr", "--detect", "phishing"]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("Heuristics.Phishing.Email.Cloaked.Username FOUND"),
        "{out}"
    );
    // An image past the pixel limit is not reported clean.
    let (code, out) = scan(none.path(), &file, &["--qr", "--max-qr-pixels", "100"]);
    assert_eq!(code, 3, "{out}");
    let (code, out) = scan(none.path(), &file, &["--qr", "--max-qr-pixels", "off"]);
    assert_eq!(code, 0, "{out}");
}

/// A greyscale image (PGM) of codes for `payloads` side by side, four pixels
/// to a module, each with its quiet zone.
#[cfg(feature = "qr")]
fn pgm(payloads: &[&str]) -> Vec<u8> {
    let codes: Vec<_> = payloads
        .iter()
        .map(|p| qrcode::QrCode::new(p.as_bytes()).unwrap())
        .collect();
    let colors: Vec<_> = codes.iter().map(|c| c.to_colors()).collect();
    let sides: Vec<usize> = codes.iter().map(|c| (c.width() + 8) * 4).collect();
    let (width, height) = (sides.iter().sum::<usize>(), *sides.iter().max().unwrap());
    let mut out = format!("P5\n{width} {height}\n255\n").into_bytes();
    for y in 0..height {
        for ((code, colors), side) in codes.iter().zip(&colors).zip(&sides) {
            let n = code.width();
            for x in 0..*side {
                let (mx, my) = (x / 4, y / 4);
                let dark = (4..n + 4).contains(&mx)
                    && (4..n + 4).contains(&my)
                    && colors[(my - 4) * n + (mx - 4)] == qrcode::Color::Dark;
                out.push(if dark { 0 } else { 255 });
            }
        }
    }
    out
}

#[cfg(feature = "qr")]
#[test]
fn the_codes_read_in_an_image_are_a_setting() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("sheet.pgm");
    std::fs::write(&file, pgm(&["https://a.example/", "https://b.example/"])).unwrap();
    let db = sigs("never present");
    let (code, out) = scan(db.path(), &file, &["--qr"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-codes", "1"]);
    assert_eq!(code, 3, "{out}");
    for all in ["off", "0"] {
        let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-codes", all]);
        assert_eq!(code, 0, "{all}: {out}");
    }
    let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-codes", "many"]);
    assert_eq!(code, 2, "{out}");
}

/// The sheet of two codes has 6 finder patterns and 2 candidate grids.
#[cfg(feature = "qr")]
#[test]
fn the_finder_patterns_and_candidate_grids_of_an_image_are_settings() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("sheet.pgm");
    std::fs::write(&file, pgm(&["https://a.example/", "https://b.example/"])).unwrap();
    let db = sigs("never present");
    for (flag, var, short, enough) in [
        ("--max-qr-finders", "EXAV_MAX_QR_FINDERS", "5", "6"),
        ("--max-qr-grids", "EXAV_MAX_QR_GRIDS", "1", "2"),
    ] {
        let (code, out) = scan(db.path(), &file, &["--qr", flag, short]);
        assert_eq!(code, 3, "{flag}: {out}");
        let (code, out) = scan(db.path(), &file, &["--qr", flag, enough]);
        assert_eq!(code, 0, "{flag}: {out}");
        for all in ["off", "0"] {
            let (code, out) = scan(db.path(), &file, &["--qr", flag, all]);
            assert_eq!(code, 0, "{flag} {all}: {out}");
        }
        let (code, out) = scan(db.path(), &file, &["--qr", flag, "many"]);
        assert_eq!(code, 2, "{flag}: {out}");
        // The variable sets it, and the flag wins over it.
        let (code, out) = scan_env(db.path(), &file, &["--qr"], &[(var, short)]);
        assert_eq!(code, 3, "{var}: {out}");
        let (code, out) = scan_env(db.path(), &file, &["--qr", flag, enough], &[(var, short)]);
        assert_eq!(code, 0, "{var} and {flag}: {out}");
    }
}

/// An icon file of two images, both the PNG of the fixture.
#[cfg(feature = "qr")]
fn icon_of_two() -> Vec<u8> {
    let side = |at: usize| {
        let n = u32::from_be_bytes(PNG[at..at + 4].try_into().unwrap());
        if n >= 256 { 0 } else { n as u8 }
    };
    let mut out = vec![0, 0, 1, 0, 2, 0];
    for k in 0..2 {
        out.extend([side(16), side(20), 0, 0, 1, 0, 32, 0]);
        out.extend((PNG.len() as u32).to_le_bytes());
        out.extend(((6 + 32 + k * PNG.len()) as u32).to_le_bytes());
    }
    out.extend(PNG);
    out.extend(PNG);
    out
}

/// A file that holds several pictures is read as far as `--max-qr-frames`
/// says, and what is left is not reported clean.
#[cfg(feature = "qr")]
#[test]
fn the_pictures_read_from_a_file_that_holds_several_are_a_setting() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("icons.ico");
    std::fs::write(&file, icon_of_two()).unwrap();
    let db = sigs("never present");
    let (code, out) = scan(db.path(), &file, &["--qr"]);
    assert_eq!(code, 0, "{out}");
    let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-frames", "1"]);
    assert_eq!(code, 3, "{out}");
    assert!(out.contains("more than 1 frames"), "{out}");
    for enough in ["2", "off", "0"] {
        let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-frames", enough]);
        assert_eq!(code, 0, "{enough}: {out}");
    }
    let (code, out) = scan(db.path(), &file, &["--qr", "--max-qr-frames", "many"]);
    assert_eq!(code, 2, "{out}");
    // The variable sets it, and the flag wins over it.
    let var = [("EXAV_MAX_QR_FRAMES", "1")];
    let (code, out) = scan_env(db.path(), &file, &["--qr"], &var);
    assert_eq!(code, 3, "{out}");
    let (code, out) = scan_env(db.path(), &file, &["--qr", "--max-qr-frames", "2"], &var);
    assert_eq!(code, 0, "{out}");
}

/// A PDF of `pages` pages of 300 by 300 points, the last drawing the code for
/// `https://www.paypal.com@evil.example/login` as one square of four points to
/// a dark module, and the others nothing.
#[cfg(all(feature = "qr", feature = "visible-text-pdf"))]
fn pdf_drawing_a_code(pages: usize) -> Vec<u8> {
    let code = qrcode::QrCode::new(b"https://www.paypal.com@evil.example/login").unwrap();
    let n = code.width();
    let mut squares = String::from("0 g\n");
    for (i, c) in code.to_colors().into_iter().enumerate() {
        if c == qrcode::Color::Dark {
            let (column, row) = (i % n, i / n);
            squares += &format!("{} {} 4 4 re f\n", 60 + 4 * column, 60 + 4 * (n - 1 - row));
        }
    }
    let kids: String = (0..pages).map(|i| format!("{} 0 R ", 3 + 2 * i)).collect();
    let mut objects = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        format!("<< /Type /Pages /Kids [{kids}] /Count {pages} >>"),
    ];
    for i in 0..pages {
        let content = if i + 1 == pages {
            squares.clone()
        } else {
            "0 g\n".to_string()
        };
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents {} 0 R >>",
            4 + 2 * i
        ));
        objects.push(format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ));
    }
    let mut out = b"%PDF-1.7\n".to_vec();
    let mut at = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        at.push(out.len());
        out.extend(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
    for offset in at {
        out.extend(format!("{offset:010} 00000 n \n").as_bytes());
    }
    out.extend(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

/// The codes the pages of a PDF draw are read, as far as the flags of the
/// drawing say, and what is left is not reported clean.
#[cfg(all(feature = "qr", feature = "visible-text-pdf"))]
#[test]
fn the_codes_a_pdf_draws_are_read_within_the_limits_of_the_drawing() {
    let dir = TempDir::new().unwrap();
    let (three, one) = (dir.path().join("three.pdf"), dir.path().join("one.pdf"));
    std::fs::write(&three, pdf_drawing_a_code(3)).unwrap();
    std::fs::write(&one, pdf_drawing_a_code(1)).unwrap();
    let db = sigs("evil.example/login");
    let (code, out) = scan(db.path(), &one, &["--qr"]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Test.Qr FOUND"), "{out}");
    let (code, out) = scan(db.path(), &one, &[]);
    assert_eq!(code, 0, "{out}");
    // (flag, variable, the file, a value that cuts the reading, a value that does not)
    let none = sigs("never present");
    for (flag, var, file, short, enough) in [
        ("--max-qr-pages", "EXAV_MAX_QR_PAGES", &three, "2", "3"),
        (
            "--max-qr-draw-ops",
            "EXAV_MAX_QR_DRAW_OPS",
            &one,
            "100",
            "100000",
        ),
        (
            "--max-qr-grid-cells",
            "EXAV_MAX_QR_GRID_CELLS",
            &one,
            "1000",
            "4000",
        ),
    ] {
        let (code, out) = scan(none.path(), file, &["--qr", flag, short]);
        assert_eq!(code, 3, "{flag}: {out}");
        assert!(out.contains(flag), "{flag}: {out}");
        for within in [enough, "off", "0"] {
            let (code, out) = scan(none.path(), file, &["--qr", flag, within]);
            assert_eq!(code, 0, "{flag} {within}: {out}");
        }
        let (code, out) = scan(none.path(), file, &["--qr", flag, "many"]);
        assert_eq!(code, 2, "{flag}: {out}");
        // The variable sets it, and the flag wins over it.
        let (code, out) = scan_env(none.path(), file, &["--qr"], &[(var, short)]);
        assert_eq!(code, 3, "{var}: {out}");
        let (code, out) = scan_env(none.path(), file, &["--qr", flag, enough], &[(var, short)]);
        assert_eq!(code, 0, "{var} and {flag}: {out}");
    }
}

#[cfg(not(feature = "qr"))]
#[test]
fn a_build_without_qr_refuses_the_flag() {
    let (_dir, file) = image();
    let db = sigs("never present");
    let (code, out) = scan(db.path(), &file, &["--qr"]);
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("--features qr"), "{out}");
}
