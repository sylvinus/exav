//! `--qr`: the payloads of the QR codes in an image are searched, under
//! `image.png!qr`, in a file and inside an archive; and the `exav-qr` command,
//! which prints them. The fixture is exav's own, a code for
//! `https://www.paypal.com@evil.example/login`.

#![cfg(feature = "qr")]

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_exav-grep");
const QR: &str = env!("CARGO_BIN_EXE_exav-qr");
const PNG: &[u8] = include_bytes!("../../exav/tests/fixtures/qr/login.png");

fn scratch(tag: &str, name: &str, bytes: &[u8]) -> PathBuf {
    let d = std::env::temp_dir().join(format!("exav-grep-qr-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(name);
    std::fs::write(&p, bytes).unwrap();
    p
}

fn run(args: &[&str], file: &PathBuf) -> Output {
    Command::new(BIN).args(args).arg(file).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn a_codes_payload_is_searched_with_qr_only() {
    let file = scratch("file", "scan.png", PNG);
    let o = run(&["--qr", "evil.example"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = stdout(&o);
    assert!(out.contains("scan.png!qr:"), "{out}");
    assert!(
        out.contains("https://www.paypal.com@evil.example/login"),
        "{out}"
    );
    let o = run(&["evil.example"], &file);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    // Past the pixel limit: said, not a quiet "no match".
    let o = run(&["--qr", "--max-qr-pixels", "100", "evil.example"], &file);
    assert_ne!(o.status.code(), Some(0), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("pixel"),
        "{o:?}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A JPEG and a TIFF are containers (of their thumbnail, of their pages) and
/// pictures too.
#[test]
fn the_code_of_a_picture_that_is_a_container_is_read() {
    let jpeg = include_bytes!("fixtures/code.jpg");
    for (name, bytes) in [
        ("code.jpg", jpeg.to_vec()),
        ("code.tif", tiff(&pgm(&["EXAV JPEG"]))),
    ] {
        let file = scratch(name, name, &bytes);
        let o = run(&["--qr", "JPEG"], &file);
        assert_eq!(o.status.code(), Some(0), "{name}: {o:?}");
        let o = Command::new(QR).arg(&file).output().unwrap();
        assert_eq!(
            stdout(&o),
            format!("{}:1:EXAV JPEG\n", file.display()),
            "{name}: {o:?}"
        );
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
}

/// The greyscale image `pgm` as a TIFF of one strip.
fn tiff(pgm: &[u8]) -> Vec<u8> {
    let mut lines = pgm.splitn(4, |&b| b == b'\n').skip(1);
    let size = std::str::from_utf8(lines.next().unwrap()).unwrap();
    let (width, height) = size.split_once(' ').unwrap();
    let pixels = lines.nth(1).unwrap();
    let tags: [(u16, u32); 8] = [
        (256, width.parse().unwrap()),
        (257, height.parse().unwrap()),
        (258, 8),
        (259, 1),
        (262, 1),
        (273, 8 + 2 + 8 * 12 + 4),
        (278, height.parse().unwrap()),
        (279, pixels.len() as u32),
    ];
    let mut out = b"II*\0\x08\0\0\0\x08\0".to_vec();
    for (tag, value) in tags {
        out.extend(tag.to_le_bytes());
        out.extend([4, 0, 1, 0, 0, 0]);
        out.extend(value.to_le_bytes());
    }
    out.extend([0; 4]);
    out.extend(pixels);
    out
}

/// A greyscale image (PGM) of codes for `payloads` side by side, four pixels
/// to a module, each with its quiet zone.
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

#[test]
fn no_limit_is_off_or_zero_in_any_case() {
    let file = scratch("nolimit", "scan.png", PNG);
    for (flag, off) in [
        ("--max-qr-pixels", "0"),
        ("--max-qr-pixels", "OFF"),
        ("--max-qr-millis", "0"),
        ("--max-qr-millis", "off"),
        ("--max-qr-codes", "0"),
        ("--max-qr-codes", "off"),
    ] {
        let o = run(&["--qr", flag, off, "evil.example"], &file);
        assert_eq!(o.status.code(), Some(0), "{flag} {off}: {o:?}");
    }
    let o = run(&["--qr", "--max-qr-codes", "many", "evil.example"], &file);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn the_codes_read_in_an_image_are_a_setting() {
    let file = scratch(
        "codes",
        "sheet.pgm",
        &pgm(&["https://a.example/", "https://b.example/"]),
    );
    let o = run(&["--qr", "example"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(stdout(&o).contains("https://a.example/") && stdout(&o).contains("https://b.example/"));
    // Past the limit: said, not a quiet "no match".
    let o = run(&["--qr", "--max-qr-codes", "1", "no such payload"], &file);
    assert_ne!(o.status.code(), Some(0), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("more than 1"),
        "{o:?}"
    );
    for all in ["off", "0"] {
        let o = run(&["--qr", "--max-qr-codes", all, "example"], &file);
        assert_eq!(o.status.code(), Some(0), "{all}: {o:?}");
    }
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// An icon file of two images, both the PNG of the fixture.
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

/// The pictures read from a file that holds several have a flag and a
/// variable: past it is said, not a quiet "no match", and the code is read
/// from the first.
#[test]
fn the_pictures_read_from_a_file_that_holds_several_are_a_setting() {
    let file = scratch("frames", "icons.ico", &icon_of_two());
    let env_run = |args: &[&str], value: &str| {
        Command::new(BIN)
            .args(args)
            .arg(&file)
            .env("EXAV_MAX_QR_FRAMES", value)
            .output()
            .unwrap()
    };
    let o = run(&["--qr", "evil.example"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let o = run(&["--qr", "--max-qr-frames", "1", "no such payload"], &file);
    assert_ne!(o.status.code(), Some(0), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("more than 1 frames"),
        "{o:?}"
    );
    let o = run(&["--qr", "--max-qr-frames", "1", "evil.example"], &file);
    assert!(stdout(&o).contains("evil.example"), "{o:?}");
    for within in ["2", "off", "0", "OFF"] {
        let o = run(&["--qr", "--max-qr-frames", within, "evil.example"], &file);
        assert_eq!(o.status.code(), Some(0), "{within}: {o:?}");
    }
    let o = run(&["--qr", "--max-qr-frames", "many", "evil.example"], &file);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    let o = env_run(&["--qr", "no such payload"], "1");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("more than 1 frames"),
        "{o:?}"
    );
    let o = env_run(&["--qr", "--max-qr-frames", "2", "evil.example"], "1");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// Each limit of a QR search has a flag and a variable. The sheet of two
/// codes has 6 finder patterns and 2 candidate grids. A time limit cannot be
/// provoked on an image this small: its variable is seen through a value that
/// is refused.
#[test]
fn each_limit_of_a_qr_search_has_a_flag_and_a_variable() {
    let file = scratch(
        "limits",
        "sheet.pgm",
        &pgm(&["https://a.example/", "https://b.example/"]),
    );
    let env_run = |args: &[&str], var: &str, value: &str| {
        Command::new(BIN)
            .args(args)
            .arg(&file)
            .env(var, value)
            .output()
            .unwrap()
    };
    // (flag, variable, a value that cuts the search, a value that does not,
    // what the cut says)
    for (flag, var, cut) in [
        (
            "--max-qr-pixels",
            "EXAV_MAX_QR_PIXELS",
            Some(("1", "1000000", "over the 1-pixel limit")),
        ),
        ("--max-qr-millis", "EXAV_MAX_QR_MILLIS", None),
        (
            "--max-qr-codes",
            "EXAV_MAX_QR_CODES",
            Some(("1", "2", "more than 1 in an image")),
        ),
        (
            "--max-qr-finders",
            "EXAV_MAX_QR_FINDERS",
            Some(("5", "6", "more than 5 finder patterns")),
        ),
        (
            "--max-qr-grids",
            "EXAV_MAX_QR_GRIDS",
            Some(("1", "2", "more than 1 candidate grids")),
        ),
    ] {
        for within in ["off", "0", "OFF"] {
            let o = run(&["--qr", flag, within, "example"], &file);
            assert_eq!(o.status.code(), Some(0), "{flag} {within}: {o:?}");
        }
        let o = run(&["--qr", flag, "many", "example"], &file);
        assert_eq!(o.status.code(), Some(2), "{flag}: {o:?}");
        // A value of the variable is read as the flag's, and the flag wins.
        let o = env_run(&["--qr", "example"], var, "many");
        assert_eq!(o.status.code(), Some(2), "{var}: {o:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains(flag), "{o:?}");
        let o = env_run(&["--qr", flag, "off", "example"], var, "many");
        assert_eq!(o.status.code(), Some(0), "{var} and {flag}: {o:?}");
        let Some((short, enough, said)) = cut else {
            continue;
        };
        // Past the limit: said, not a quiet "no match".
        let o = run(&["--qr", flag, short, "no such payload"], &file);
        assert_ne!(o.status.code(), Some(0), "{flag}: {o:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains(said), "{o:?}");
        let o = run(&["--qr", flag, enough, "example"], &file);
        assert_eq!(o.status.code(), Some(0), "{flag} {enough}: {o:?}");
        let o = env_run(&["--qr", "no such payload"], var, short);
        assert!(
            String::from_utf8_lossy(&o.stderr).contains(said),
            "{var}: {o:?}"
        );
        let o = env_run(&["--qr", flag, enough, "example"], var, short);
        assert_eq!(o.status.code(), Some(0), "{var} and {flag}: {o:?}");
    }
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A ZIP of one member, with its central directory.
fn zip_member(name: &str, method: u16, crc: u32, packed: &[u8], size: usize) -> Vec<u8> {
    let mut zip = b"PK\x03\x04".to_vec();
    let tail = |zip: &mut Vec<u8>| {
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(size as u32).to_le_bytes());
        zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    };
    for n in [20u16, 0, method, 0, 0] {
        zip.extend_from_slice(&n.to_le_bytes());
    }
    tail(&mut zip);
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(name.as_bytes());
    zip.extend_from_slice(packed);
    let directory = zip.len();
    zip.extend_from_slice(b"PK\x01\x02");
    for n in [20u16, 20, 0, method, 0, 0] {
        zip.extend_from_slice(&n.to_le_bytes());
    }
    tail(&mut zip);
    // No extra field, comment or file attributes, and the header at 0.
    zip.extend_from_slice(&[0; 16]);
    zip.extend_from_slice(name.as_bytes());
    let size_of_directory = zip.len() - directory;
    zip.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    zip.extend_from_slice(&(size_of_directory as u32).to_le_bytes());
    zip.extend_from_slice(&(directory as u32).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip
}

/// A ZIP of one stored member.
fn zip_of(name: &str, body: &[u8]) -> Vec<u8> {
    zip_member(name, 0, 0, body, body.len())
}

/// A ZIP of one stored member, ZipCrypto-encrypted with `password`.
fn zip_locked(name: &str, body: &[u8], password: &str) -> Vec<u8> {
    use exav_unpack::zip_write::{FileOptions, Method, ZipWriter};
    use std::io::Write;
    let mut w = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = FileOptions::default()
        .method(Method::Stored)
        .zipcrypto(password.as_bytes());
    w.start_file(name, opts).unwrap();
    w.write_all(body).unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
fn exav_qr_tries_the_passwords_it_is_given_on_an_encrypted_member() {
    let file = scratch("locked", "a.zip", &zip_locked("scan.png", PNG, "hunter2"));
    let o = Command::new(QR).arg(&file).output().unwrap();
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(!stdout(&o).contains("evil.example"), "{o:?}");
    let o = Command::new(QR)
        .args(["--passwords", "wrong", "--passwords", "hunter2"])
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("https://www.paypal.com@evil.example/login"),
        "{o:?}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// `--passwords-from` and `EXAV_PASSWORDS` are the scanner's: a file of one
/// password a line, and a comma-separated variable.
#[test]
fn exav_qr_reads_passwords_from_a_file_and_the_environment() {
    let file = scratch(
        "locked-from",
        "a.zip",
        &zip_locked("scan.png", PNG, "hunter2"),
    );
    let list = scratch("locked-list", "pw.txt", b"wrong\nhunter2\n");
    let found = |o: &Output| {
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        assert!(stdout(o).contains("evil.example/login"), "{o:?}");
    };
    let o = Command::new(QR)
        .arg("--passwords-from")
        .arg(&list)
        .arg(&file)
        .output()
        .unwrap();
    found(&o);
    let o = Command::new(QR)
        .env("EXAV_PASSWORDS", "wrong,hunter2")
        .arg(&file)
        .output()
        .unwrap();
    found(&o);
    // A list that cannot be read stops the run, rather than searching under
    // fewer passwords than were given.
    let o = Command::new(QR)
        .arg("--passwords-from")
        .arg(list.with_file_name("nothing.txt"))
        .arg(&file)
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--passwords-from"),
        "{o:?}"
    );
    for p in [&file, &list] {
        std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
    }
}

#[test]
fn a_code_in_an_archive_member_is_searched() {
    let zip = zip_of("inner/scan.png", PNG);
    let file = scratch("zip", "a.zip", &zip);
    let o = run(&["--qr", "evil.example/login"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("a.zip!inner/scan.png!qr:"),
        "{}",
        stdout(&o)
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A PDF whose one image XObject holds the pixels of a code for `payload`,
/// eight bits a pixel and no filter: no file header to tell it is an image.
fn pdf_with_raw_code(payload: &str) -> Vec<u8> {
    let pgm = pgm(&[payload]);
    // The pixels follow the three header lines.
    let pixels = pgm
        .iter()
        .enumerate()
        .filter(|(_, b)| **b == b'\n')
        .nth(2)
        .unwrap()
        .0
        + 1;
    let samples = &pgm[pixels..];
    let side = samples.len().isqrt();
    let mut pdf = format!(
        "%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width {side} /Height {side} \
         /BitsPerComponent 8 /ColorSpace /DeviceGray /Length {} >>\nstream\n",
        samples.len()
    )
    .into_bytes();
    pdf.extend_from_slice(samples);
    pdf.extend_from_slice(b"\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n");
    pdf
}

#[test]
fn a_code_in_a_raw_image_of_a_pdf_is_searched() {
    let pdf = pdf_with_raw_code("https://www.paypal.com@evil.example/login");
    let file = scratch("pdf", "scan.pdf", &pdf);
    let o = run(&["--qr", "evil.example/login"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(
        stdout(&o).contains("scan.pdf!pdf-obj-1-0!qr:"),
        "{}",
        stdout(&o)
    );
    let o = run(&["evil.example/login"], &file);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// An image that is recognised and not read (it does not decode, or it is a
/// PDF image in a color space that is not read) is reported unreadable under
/// `--qr`, as an image that could not be read is, and is quiet without it.
#[test]
fn an_image_that_is_not_read_is_reported_under_qr() {
    let lab = b"%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 2 /Height 2 \
        /BitsPerComponent 8 /ColorSpace [/Lab << /WhitePoint [0.95 1 1.09] >>] \
        /Length 12 >>\nstream\nabcdefghijkl\nendstream\nendobj\n\
        trailer\n<< /Root 1 0 R >>\n%%EOF\n";
    for (name, bytes, why) in [
        ("cut.png", &PNG[..60], "does not decode"),
        ("lab.pdf", &lab[..], "not read"),
    ] {
        let file = scratch("unread", name, bytes);
        let o = run(&["--qr", "evil.example"], &file);
        assert_eq!(o.status.code(), Some(3), "{name}: {o:?}");
        let err = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(err.contains(name) && err.contains(why), "{name}: {err}");
        let o = run(&["evil.example"], &file);
        assert_eq!(o.status.code(), Some(1), "{name}: {o:?}");
        assert!(o.stderr.is_empty(), "{name}: {o:?}");
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
}

const PAYLOAD: &str = "https://www.paypal.com@evil.example/login";

fn exav_qr(args: &[&str], path: &PathBuf) -> Output {
    Command::new(QR).args(args).arg(path).output().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// A greyscale image with no code in it.
fn blank_pgm() -> Vec<u8> {
    let mut v = b"P5\n64 64\n255\n".to_vec();
    v.extend(std::iter::repeat_n(255u8, 64 * 64));
    v
}

#[test]
fn exav_qr_prints_the_code_of_an_image_in_an_archive_with_its_location() {
    let file = scratch("qr-zip", "a.zip", &zip_of("inner/scan.png", PNG));
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let want = format!("{}!inner/scan.png:1:{PAYLOAD}\n", file.display());
    assert_eq!(stdout(&o), want);
    assert!(o.stderr.is_empty(), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn exav_qr_prints_the_code_of_a_raw_image_of_a_pdf() {
    let file = scratch("qr-pdf", "scan.pdf", &pdf_with_raw_code(PAYLOAD));
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let want = format!("{}!pdf-obj-1-0:1:{PAYLOAD}\n", file.display());
    assert_eq!(stdout(&o), want);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// The name of an image that is not UTF-8 is written as its bytes, in front of
/// its code and in what is said of an image that does not decode. Only Linux
/// makes such a file: macOS refuses the name.
#[cfg(target_os = "linux")]
#[test]
fn exav_qr_writes_a_file_name_that_is_not_utf8_as_its_bytes() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let dir = std::env::temp_dir().join(format!("exav-grep-qr-{}-bytes", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let good = dir.join(OsStr::from_bytes(b"caf\xe9.png"));
    std::fs::write(&good, PNG).unwrap();
    let o = exav_qr(&[], &good);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let want = [
        good.as_os_str().as_bytes(),
        format!(":1:{PAYLOAD}\n").as_bytes(),
    ]
    .concat();
    assert_eq!(o.stdout, want);

    let cut = dir.join(OsStr::from_bytes(b"cut\xe9.png"));
    std::fs::write(&cut, &PNG[..60]).unwrap();
    let o = exav_qr(&[], &cut);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let said = [
        b"exav-qr: ".as_slice(),
        cut.as_os_str().as_bytes(),
        b": could not read",
    ]
    .concat();
    assert!(
        o.stderr.windows(said.len()).any(|w| w == said),
        "{}",
        stderr(&o)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn exav_qr_reads_a_directory_only_with_r() {
    let dir = std::env::temp_dir().join(format!("exav-grep-qr-{}-tree", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(dir.join("a.png"), PNG).unwrap();
    std::fs::write(dir.join("sub/b.pgm"), pgm(&["https://b.example/"])).unwrap();
    // Neither a text nor a container without members has anything to print.
    std::fs::write(dir.join("notes.txt"), b"nothing to see").unwrap();
    std::fs::write(
        dir.join("empty.zip"),
        b"PK\x05\x06\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",
    )
    .unwrap();
    let o = exav_qr(&[], &dir);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(stderr(&o).contains("is a directory (use -r)"), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let o = exav_qr(&["-r"], &dir);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let mut lines: Vec<String> = stdout(&o).lines().map(str::to_string).collect();
    lines.sort();
    let d = dir.display();
    assert_eq!(
        lines,
        [
            format!("{d}/a.png:1:{PAYLOAD}"),
            format!("{d}/sub/b.pgm:1:https://b.example/")
        ]
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn exav_qr_exits_1_when_no_code_was_found_and_nothing_was_left_unread() {
    let file = scratch("qr-none", "blank.pgm", &blank_pgm());
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty() && o.stderr.is_empty(), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn exav_qr_exits_2_for_a_path_it_cannot_open() {
    let missing = PathBuf::from("/nonexistent/exav-qr/scan.png");
    let o = exav_qr(&[], &missing);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    assert!(stderr(&o).contains("scan.png"), "{o:?}");
}

#[test]
fn exav_qr_says_an_image_that_does_not_decode_and_exits_3() {
    let file = scratch("qr-broken", "cut.png", &PNG[..60]);
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = stderr(&o);
    assert!(
        err.contains("exav-qr:") && err.contains("cut.png") && err.contains("does not decode"),
        "{err}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn exav_qr_says_a_pdf_image_it_does_not_read_and_exits_3() {
    let pdf = b"%PDF-1.4\n1 0 obj\n<< /Type /XObject /Subtype /Image /Width 2 /Height 2 \
        /BitsPerComponent 8 /ColorSpace [/Lab << /WhitePoint [0.95 1 1.09] >>] \
        /Length 12 >>\nstream\nabcdefghijkl\nendstream\nendobj\n\
        trailer\n<< /Root 1 0 R >>\n%%EOF\n";
    let file = scratch("qr-lab", "scan.pdf", pdf);
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = stderr(&o);
    assert!(
        err.contains("exav-qr:") && err.contains("scan.pdf") && err.contains("not read"),
        "{err}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn exav_qr_limits_are_flags_with_variables_and_a_limit_reached_is_said() {
    let file = scratch("qr-limit", "scan.png", PNG);
    let env_run = |args: &[&str], value: &str| {
        Command::new(QR)
            .args(args)
            .arg(&file)
            .env("EXAV_MAX_QR_PIXELS", value)
            .output()
            .unwrap()
    };
    let o = exav_qr(&["--max-qr-pixels", "100"], &file);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(stderr(&o).contains("100-pixel"), "{o:?}");
    let o = env_run(&[], "100");
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(stderr(&o).contains("100-pixel"), "{o:?}");
    // The flag wins over the variable, and `off` is no limit.
    let o = env_run(&["--max-qr-pixels", "off"], "100");
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let o = exav_qr(&["--max-qr-pixels", "many"], &file);
    assert_eq!(o.status.code(), Some(2), "{o:?}");
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A PGM of `side` by `side` white pixels, as [`deflated_white`].
fn deflated_white_pgm(side: usize) -> (Vec<u8>, usize, u32) {
    deflated_white(format!("P5\n{side} {side}\n255\n").into_bytes(), side)
}

/// `head` (bytes below 144, written as literals) and then `side` squared white
/// bytes, as a deflate stream a few kilobytes long (one block with fixed
/// Huffman codes: a white byte, then matches of 258 bytes at distance 1), the
/// size of the file and its CRC-32.
fn deflated_white(head: Vec<u8>, side: usize) -> (Vec<u8>, usize, u32) {
    struct Bits {
        out: Vec<u8>,
        acc: u64,
        n: u32,
    }
    impl Bits {
        fn put(&mut self, value: u32, len: u32) {
            self.acc |= u64::from(value) << self.n;
            self.n += len;
            while self.n >= 8 {
                self.out.push(self.acc as u8);
                self.acc >>= 8;
                self.n -= 8;
            }
        }
        /// A Huffman code, which is packed from its first bit.
        fn code(&mut self, code: u32, len: u32) {
            self.put(code.reverse_bits() >> (32 - len), len);
        }
    }
    let mut bits = Bits {
        out: Vec::new(),
        acc: 0,
        n: 0,
    };
    bits.put(1, 1); // the last block
    bits.put(1, 2); // with fixed codes
    for &b in &head {
        bits.code(0x30 + u32::from(b), 8); // a literal below 144
    }
    let white = |bits: &mut Bits| bits.code(0x190 + (255 - 144), 9);
    white(&mut bits);
    let mut left = side * side - 1;
    while left >= 258 {
        bits.code(0xc5, 8); // length 258
        bits.code(0, 5); // distance 1
        left -= 258;
    }
    for _ in 0..left {
        white(&mut bits);
    }
    bits.code(0, 7); // end of block
    bits.put(0, 7); // pad to a byte
    let mut crc = u32::MAX;
    for byte in head
        .iter()
        .copied()
        .chain(std::iter::repeat_n(255, side * side))
    {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    (bits.out, head.len() + side * side, !crc)
}

#[test]
fn exav_qr_says_an_image_too_long_to_hold_and_prints_nothing_of_it() {
    // A member decoded as it is read is held whole up to 4 MiB, whatever the
    // limit: this one is longer.
    let (packed, size, crc) = deflated_white_pgm(2200);
    let zip = zip_member("white.pgm", 8, crc, &packed, size);
    let file = scratch("qr-long", "a.zip", &zip);
    let o = exav_qr(&["--max-object-bytes", "1M"], &file);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = stderr(&o);
    assert!(
        err.contains("white.pgm") && err.contains("over the 1048576-byte limit"),
        "{err}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, &b| n << 8 | u32::from(b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            match i <= chunk.len() {
                true => out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize])),
                false => out.push('='),
            }
        }
    }
    out
}

/// A message whose second part is the PNG of a code, as a base64 attachment.
fn mail_with_code() -> String {
    let png = base64(PNG);
    let wrapped: Vec<&str> = (0..png.len())
        .step_by(76)
        .map(|at| &png[at..png.len().min(at + 76)])
        .collect();
    format!(
        "From: billing@example.invalid\r\nTo: victim@example.invalid\r\nSubject: Invoice\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
         --b\r\nContent-Type: text/plain\r\n\r\nSee the attached code.\r\n\
         --b\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\
         Content-Disposition: attachment; filename=\"code.png\"\r\n\r\n{}\r\n--b--\r\n",
        wrapped.join("\r\n")
    )
}

/// The scanner reads what a page or a flat XML Office document carries in its
/// text, and what a message holds in its parts, and so does `exav-qr`: the
/// images exav's own `--qr` reads in the same files are read here.
#[test]
fn exav_qr_reads_the_images_in_the_text_of_a_page_and_the_parts_of_a_message() {
    let png = base64(PNG);
    let page = format!(r#"<html><body><img src="data:image/png;base64,{png}"></body></html>"#);
    let word = format!(
        r#"<?xml version="1.0"?><?mso-application progid="Word.Document"?><w:wordDocument xmlns:w="urn:w"><w:binData w:name="wordml://1.png">{png}</w:binData></w:wordDocument>"#
    );
    let mail = mail_with_code();
    for (name, body) in [
        ("page.html", page.as_bytes()),
        ("doc.xml", word.as_bytes()),
        ("mail.eml", mail.as_bytes()),
    ] {
        let file = scratch("qr-text", name, body);
        let o = exav_qr(&[], &file);
        assert_eq!(o.status.code(), Some(0), "{name}: {o:?}");
        let out = stdout(&o);
        assert!(
            out.starts_with(&format!("{}!", file.display()))
                && out.ends_with(&format!(":1:{PAYLOAD}\n")),
            "{name}: {out}"
        );
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }
}

/// `--qr` reads the pictures of a message by its parts, as `exav-qr` does.
#[test]
fn exav_grep_qr_reads_the_pictures_of_a_message() {
    let file = scratch("qr-mail", "mail.eml", mail_with_code().as_bytes());
    let o = run(&["--qr", "evil.example"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let out = stdout(&o);
    assert!(
        out.contains(&format!("mail.eml!email-part-2!qr:1:{PAYLOAD}\n")),
        "{out}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A message is opened by its parts, which do not hold its headers: a search
/// by line finds them as a part of their own, once.
#[test]
fn a_search_by_line_still_reads_the_headers_of_a_message() {
    let file = scratch("qr-headers", "mail.eml", mail_with_code().as_bytes());
    let o = run(&["Invoice"], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(
        stdout(&o),
        format!("{}!headers:3:Subject: Invoice\n", file.display())
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// A Targa file has no signature: only its header says it is an image.
#[test]
fn exav_qr_says_a_targa_image_too_long_to_hold() {
    // Grey, 8 bits, 2048 by 2048, rows from the top.
    let head = vec![0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 8, 8, 0x20];
    let (packed, size, crc) = deflated_white(head, 2048);
    let zip = zip_member("white.tga", 8, crc, &packed, size);
    let file = scratch("qr-long-tga", "a.zip", &zip);
    let o = exav_qr(&["--max-object-bytes", "1M"], &file);
    assert_eq!(o.status.code(), Some(3), "{o:?}");
    let err = stderr(&o);
    assert!(
        err.contains("white.tga") && err.contains("over the 1048576-byte limit"),
        "{err}"
    );
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

#[test]
fn exav_qr_shows_the_control_characters_of_a_payload_as_escapes() {
    let file = scratch("qr-escape", "sheet.pgm", &pgm(&["a\nb\u{1b}[2Jc\u{202e}d"]));
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let want = format!("{}:1:a\\nb\\u{{1b}}[2Jc\\u{{202e}}d\n", file.display());
    assert_eq!(stdout(&o), want);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}

/// What the pages of a PDF draw, read in a build that has the PDF text reader.
#[cfg(feature = "text-pdf")]
mod drawn {
    use super::*;

    /// A PDF whose object `n` is `objects[n - 1]`, the first being the catalog.
    fn pdf(objects: &[String]) -> Vec<u8> {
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

    /// A PDF of pages of 300 by 300 points, each drawing its own content, and
    /// `catalog` (more entries of the catalog).
    fn pages_pdf(contents: &[String], catalog: &str) -> Vec<u8> {
        let kids: String = (0..contents.len())
            .map(|i| format!("{} 0 R ", 3 + 2 * i))
            .collect();
        let mut objects = vec![
            format!("<< /Type /Catalog /Pages 2 0 R {catalog} >>"),
            format!(
                "<< /Type /Pages /Kids [{kids}] /Count {} >>",
                contents.len()
            ),
        ];
        for (i, content) in contents.iter().enumerate() {
            objects.push(format!(
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 300] /Contents {} 0 R >>",
                4 + 2 * i
            ));
            objects.push(format!(
                "<< /Length {} >>\nstream\n{content}\nendstream",
                content.len()
            ));
        }
        pdf(&objects)
    }

    /// The code for `PAYLOAD` as one `re f` square of four points to a dark
    /// module, 60 points from the page's edges.
    fn squares() -> String {
        let code = qrcode::QrCode::new(PAYLOAD.as_bytes()).unwrap();
        let n = code.width();
        let mut out = String::from("0 g\n");
        for (i, c) in code.to_colors().into_iter().enumerate() {
            if c == qrcode::Color::Dark {
                let (column, row) = (i % n, i / n);
                out += &format!("{} {} 4 4 re f\n", 60 + 4 * column, 60 + 4 * (n - 1 - row));
            }
        }
        out
    }

    #[test]
    fn a_code_a_page_draws_is_searched_and_printed() {
        let file = scratch("drawn", "page.pdf", &pages_pdf(&[squares()], ""));
        let o = run(&["--qr", "evil.example/login"], &file);
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        let want = format!("{}!qr:1:{PAYLOAD}\n", file.display());
        assert_eq!(stdout(&o), want);
        // Not without --qr: the bytes of the file do not hold it.
        let o = run(&["evil.example/login"], &file);
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        let o = exav_qr(&[], &file);
        assert_eq!(o.status.code(), Some(0), "{o:?}");
        assert_eq!(stdout(&o), format!("{}:1:{PAYLOAD}\n", file.display()));
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    /// A picture drawn inline in the content of a page is read, so the file
    /// is not said to hold one that was not: no code, and nothing unread.
    #[test]
    fn exav_qr_does_not_say_an_inline_picture_of_a_page_is_unread() {
        let content = format!(
            "q 10 0 0 10 0 0 cm\nBI /W 4 /H 4 /BPC 8 /CS /G /F /AHx ID {}> EI Q\n",
            "ff".repeat(16)
        );
        let file = scratch("drawn-inline", "inline.pdf", &pages_pdf(&[content], ""));
        let o = exav_qr(&[], &file);
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        assert_eq!(stderr(&o), "", "{o:?}");
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    /// A file whose pages were not all read, or not read, has no code found
    /// and says why (exit 3), not a quiet "none".
    #[test]
    fn exav_qr_says_what_it_did_not_examine_of_a_pdf() {
        let encrypted = std::fs::read(format!(
            "{}/../exav-unpack/tests/fixtures/pdf/page_user_password_aes_256.pdf",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let file = scratch("drawn-locked", "locked.pdf", &encrypted);
        let o = exav_qr(&[], &file);
        assert_eq!(o.status.code(), Some(3), "{o:?}");
        assert!(stderr(&o).contains("an encrypted PDF"), "{o:?}");
        std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
    }

    /// Each limit of the drawing has a flag and a variable, in `exav-grep`
    /// and in `exav-qr`.
    #[test]
    fn each_limit_of_the_drawing_has_a_flag_and_a_variable() {
        let blank = "0 g\n".to_string();
        let three = scratch(
            "drawn-pages",
            "three.pdf",
            &pages_pdf(&[blank.clone(), blank, squares()], ""),
        );
        let one = scratch("drawn-one", "one.pdf", &pages_pdf(&[squares()], ""));
        // (flag, variable, the file, a value that cuts the search, a value
        // that does not, the exit code of the cut, what it says). The last two
        // cut the close-up of the code: the page drawn whole still shows it.
        for (flag, var, file, short, enough, cut, said) in [
            (
                "--max-qr-pages",
                "EXAV_MAX_QR_PAGES",
                &three,
                "2",
                "3",
                3,
                "--max-qr-pages",
            ),
            (
                "--max-qr-draw-ops",
                "EXAV_MAX_QR_DRAW_OPS",
                &one,
                "100",
                "100000",
                0,
                "--max-qr-draw-ops",
            ),
            (
                "--max-qr-grid-cells",
                "EXAV_MAX_QR_GRID_CELLS",
                &one,
                "1000",
                "4000",
                0,
                "--max-qr-grid-cells",
            ),
        ] {
            let o = exav_qr(&[flag, short], file);
            assert_eq!(o.status.code(), Some(cut), "{flag}: {o:?}");
            assert!(stderr(&o).contains(said), "{flag}: {o:?}");
            for within in [enough, "off", "0"] {
                let o = exav_qr(&[flag, within], file);
                assert_eq!(o.status.code(), Some(0), "{flag} {within}: {o:?}");
                assert!(!stderr(&o).contains(said), "{flag} {within}: {o:?}");
            }
            let o = exav_qr(&[flag, "many"], file);
            assert_eq!(o.status.code(), Some(2), "{flag}: {o:?}");
            let env = |args: &[&str], value: &str| {
                Command::new(QR)
                    .args(args)
                    .arg(file)
                    .env(var, value)
                    .output()
                    .unwrap()
            };
            assert!(stderr(&env(&[], short)).contains(said), "{var}");
            let o = env(&[flag, enough], short);
            assert_eq!(o.status.code(), Some(0), "{var} and {flag}: {o:?}");
            assert!(!stderr(&o).contains(said), "{var} and {flag}: {o:?}");
            // exav-grep takes the same flags.
            let o = run(&["--qr", flag, short, "no such payload"], file);
            assert_ne!(o.status.code(), Some(0), "{flag}: {o:?}");
            assert!(stderr(&o).contains(said), "{flag}: {o:?}");
        }
        for file in [three, one] {
            std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
        }
    }
}

/// A backslash is written doubled, so that `\n` in the output is always an
/// escape and a payload of the two characters `\` and `n` is told from a newline.
#[test]
fn exav_qr_doubles_the_backslash_of_a_payload() {
    let file = scratch("qr-backslash", "sheet.pgm", &pgm(&["C:\\new\\table\nx"]));
    let o = exav_qr(&[], &file);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    let want = format!("{}:1:C:\\\\new\\\\table\\nx\n", file.display());
    assert_eq!(stdout(&o), want);
    std::fs::remove_dir_all(file.parent().unwrap()).unwrap();
}
